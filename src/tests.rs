/// MIT License
///
/// Copyright (c) 2023 Robin Syihab <r@nu.id>
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"),
/// to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
/// and/or sell copies of the Software and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
/// OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
/// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF
/// OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
///
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Once;

use actix_web::{test as actix_test, web, App};
use futures::future::join_all;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::crypto::{sign_message, verify_signature};
use crate::{move_by_hash, nonce, save_file, EMPTY_SHA256};

const TEST_KEY: &[u8] = b"crMwNFYF1cPeFqC16h43viK87zSEqlvt";
static INIT_ENV: Once = Once::new();

struct TestDir {
    path: PathBuf,
    dir_index: String,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let base = env::temp_dir().join(format!(
            "rantang_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        INIT_ENV.call_once(|| {
            let default_dir = env::temp_dir().join(format!("rantang_default_{}", std::process::id()));
            let _ = fs::create_dir_all(&default_dir);
            env::set_var("OUT_DIR", default_dir.to_str().unwrap());
            env::set_var("SECRET_KEY", std::str::from_utf8(TEST_KEY).unwrap());
        });

        let dir_index = format!("T_{}", tag);
        env::set_var(format!("OUT_DIR_{}", dir_index), base.to_str().unwrap());

        Self {
            path: base,
            dir_index,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_multipart_body(
    boundary: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
            filename
        )
        .as_bytes(),
    );
    body.extend_from_slice(format!("Content-Type: {}\r\n\r\n", content_type).as_bytes());
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
    body
}

fn build_test_request(
    dir_index: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> actix_test::TestRequest {
    let boundary = "rantangboundary123456";
    let body = build_multipart_body(boundary, filename, content_type, data);
    let n = nonce::nonce();
    let sig = sign_message(TEST_KEY, n.to_string().as_bytes());

    actix_test::TestRequest::post()
        .uri("/upload")
        .insert_header((
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        ))
        .insert_header(("X-Nonce", n.to_string()))
        .insert_header(("X-Signature", sig))
        .insert_header(("X-Dir-Index", dir_index))
        .set_payload(body)
}

fn list_tmp_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with(".tmp-") || n.starts_with("tmp-"))
                .unwrap_or(false)
        })
        .collect()
}

// test create signature and verify
#[test]
fn test_sign_and_verify() {
    let signature = sign_message(TEST_KEY, b"world");
    assert_eq!(verify_signature(TEST_KEY, b"world", &signature), true);
}

#[test]
fn test_verify_bad_signature() {
    assert_eq!(verify_signature(TEST_KEY, b"world", "bad_signature"), false);
    let signature = sign_message(TEST_KEY, b"world");
    assert_eq!(verify_signature(TEST_KEY, b"world2", &signature), false);
}

#[test]
fn test_move_by_hash_rejects_empty_and_mismatched_hash() {
    let dir = TestDir::new("MOVE_HASH");

    // 1. Empty file must be rejected and never renamed to EMPTY_SHA256
    let empty_tmp = dir.path().join(".tmp-empty");
    File::create(&empty_tmp).unwrap();
    assert!(move_by_hash(&empty_tmp, "pdf", EMPTY_SHA256).is_err());
    assert!(move_by_hash(&empty_tmp, "pdf", "0000").is_err());
    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA256)).exists());

    // 2. Non-empty file with mismatched expected hash must be rejected
    let payload = b"%PDF-1.4\nhello world\n%%EOF\n";
    let tmp = dir.path().join(".tmp-mismatch");
    {
        let mut f = File::create(&tmp).unwrap();
        f.write_all(payload).unwrap();
        f.sync_all().unwrap();
    }
    assert!(move_by_hash(&tmp, "pdf", "deadbeef").is_err());
    assert!(tmp.exists());

    // 3. Matching hash succeeds and renames to {hash}.{ext}
    let expected = sha256_hex(payload);
    let actual = move_by_hash(&tmp, "pdf", &expected).unwrap();
    assert_eq!(actual, expected);
    assert!(!tmp.exists());
    let stored = fs::read(dir.path().join(format!("{}.pdf", expected))).unwrap();
    assert_eq!(stored, payload);
}

#[actix_rt::test]
async fn test_upload_multichunk_pdf_preserves_full_content_and_hash() {
    let dir = TestDir::new("MULTICHUNK");
    let app = actix_test::init_service(App::new().route("/upload", web::post().to(save_file))).await;

    // 256 KB PDF payload — spans multiple Actix multipart chunks
    let mut payload = b"%PDF-1.4\n".to_vec();
    for i in 0..8192u32 {
        payload.extend_from_slice(format!("line {:08} abcdefghijklmnop\n", i).as_bytes());
    }
    payload.extend_from_slice(b"%%EOF\n");
    let expected_hash = sha256_hex(&payload);
    assert_ne!(expected_hash, EMPTY_SHA256);

    let req = build_test_request(&dir.dir_index, "surat.pdf", "application/pdf", &payload)
        .to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "status: {}", resp.status());

    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha256"].as_str(), Some(expected_hash.as_str()));
    assert_eq!(json["extension"].as_str(), Some("pdf"));

    let stored = fs::read(dir.path().join(format!("{}.pdf", expected_hash))).unwrap();
    assert_eq!(stored.len(), payload.len());
    assert_eq!(stored, payload);
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_small_file_under_10_bytes_does_not_panic() {
    let dir = TestDir::new("SMALL");
    let app = actix_test::init_service(App::new().route("/upload", web::post().to(save_file))).await;

    let payload = b"hi!\n";
    let expected_hash = sha256_hex(payload);

    let req = build_test_request(&dir.dir_index, "note.txt", "text/plain", payload).to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "status: {}", resp.status());

    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha256"].as_str(), Some(expected_hash.as_str()));
    assert_eq!(json["extension"].as_str(), Some("txt"));

    let stored = fs::read(dir.path().join(format!("{}.txt", expected_hash))).unwrap();
    assert_eq!(stored, payload);
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_concurrent_uploads_same_filename_do_not_collide_or_overwrite() {
    let dir = TestDir::new("CONCURRENT");
    let app = actix_test::init_service(App::new().route("/upload", web::post().to(save_file))).await;

    // 12 concurrent requests with the exact same filename ("document.pdf")
    let payloads: Vec<Vec<u8>> = (0..12u32)
        .map(|idx| {
            let mut buf = format!("%PDF-1.4\n%doc-{}\n", idx).into_bytes();
            let line = format!("payload-{:02}-xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", idx);
            for _ in 0..2048 {
                buf.extend_from_slice(line.as_bytes());
            }
            buf.extend_from_slice(b"%%EOF\n");
            buf
        })
        .collect();

    let futs = payloads.iter().map(|p| {
        let req = build_test_request(&dir.dir_index, "document.pdf", "application/pdf", p)
            .to_request();
        actix_test::call_service(&app, req)
    });

    let responses = join_all(futs).await;
    assert_eq!(responses.len(), payloads.len());

    for (resp, payload) in responses.into_iter().zip(payloads.iter()) {
        assert!(resp.status().is_success(), "status: {}", resp.status());
        let json: Value = actix_test::read_body_json(resp).await;
        let expected_hash = sha256_hex(payload);
        let returned_hash = json["sha256"].as_str().unwrap();
        assert_ne!(returned_hash, EMPTY_SHA256);
        assert_eq!(returned_hash, expected_hash);

        let stored = fs::read(dir.path().join(format!("{}.pdf", expected_hash))).unwrap();
        assert_eq!(&stored, payload);
    }

    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA256)).exists());
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_empty_file_rejected_and_cleans_up_temp() {
    let dir = TestDir::new("EMPTY");
    let app = actix_test::init_service(App::new().route("/upload", web::post().to(save_file))).await;

    let req = build_test_request(&dir.dir_index, "empty.pdf", "application/pdf", b"").to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert!(!resp.status().is_success());

    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA256)).exists());
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_blob_png_saves_with_detected_png_extension() {
    let dir = TestDir::new("BLOBPNG");
    let app = actix_test::init_service(App::new().route("/upload", web::post().to(save_file))).await;

    let png_bytes = fs::read("img/rantang.png").unwrap();
    let expected_hash = sha256_hex(&png_bytes);

    let req = build_test_request(&dir.dir_index, "blob", "image/png", &png_bytes).to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "status: {}", resp.status());

    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha256"].as_str(), Some(expected_hash.as_str()));
    assert_eq!(json["extension"].as_str(), Some("png"));

    let stored = fs::read(dir.path().join(format!("{}.png", expected_hash))).unwrap();
    assert_eq!(stored, png_bytes);
    assert!(!dir.path().join(format!("{}.jpg", expected_hash)).exists());
    assert!(list_tmp_files(dir.path()).is_empty());
}
