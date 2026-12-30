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
use actix_cors::Cors;
use actix_error::ErrorBadRequest;
use actix_multipart::Multipart;
use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error as actix_error, middleware, web, App, HttpRequest, HttpResponse, HttpServer,
};
use anyhow::Result;
use clap::Parser;
use dotenvy::dotenv;
use error::{to_str_err, ApiResult, MyError};
use futures::{StreamExt, TryStreamExt, future::Either};
use image::ImageFormat;
use log::debug;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::future::{ready, Ready};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, io};

use crate::error::img_error;
use crate::rate_limiter::RateLimiter;

mod error;
#[cfg(test)]
mod tests;

mod crypto;
mod nonce;
mod rate_limiter;

/// SHA-256 hex digest of empty (0-byte) input.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII guard that removes a temporary upload file unless explicitly disarmed after rename.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn create_unique_temp_file(out_dir: &str) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(out_dir).join(format!(".tmp-{}-{}-{}", pid, nanos, seq));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Failed to allocate unique temporary file",
    ))
}

fn detect_allowed_image_extension(head: &[u8]) -> Result<&'static str, MyError> {
    let format = image::guess_format(head).map_err(img_error)?;
    match format {
        ImageFormat::Png => Ok("png"),
        ImageFormat::Jpeg => Ok("jpg"),
        ImageFormat::Gif => Ok("gif"),
        ImageFormat::WebP => Ok("webp"),
        _ => Err(actix_web::error::InternalError::new(
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid image format. Must be JPEG, PNG, GIF, or WebP.",
            ),
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
        )
        .into()),
    }
}

/// Gets the header value from an [`HttpRequest`](HttpRequest) object.
///
/// # Arguments
///
/// * `key` - A string slice with the name of the header.
/// * `req` - An [`HttpRequest`](HttpRequest) reference.
///
/// # Errors
///
/// If the `key` is not present in the `req`'s headers, or if the value of the
/// header
/// is an empty string, an [`ErrorBadRequest`](ErrorBadRequest) is returned.
///
/// # Examples
///
/// ```
/// let req = HttpRequest::new(Method::GET, "localhost".parse().unwrap(),
/// false);
/// let res = get_header_value("key", &req);
/// assert!(res.is_err());
/// ```
pub(crate) fn get_header_value<'a>(key: &str, req: &'a HttpRequest) -> Result<&'a str, MyError> {
    let value = req
        .headers()
        .get(key)
        .ok_or_else(|| ErrorBadRequest(format!("No {} header", key)))?
        .to_str()
        .map_err(to_str_err)?;

    if value.is_empty() {
        return Err(ErrorBadRequest(format!("{} header is empty", key)).into());
    }

    Ok(value)
}

/// Verifies a signature against a range of nonces using a secret key.
///
/// # Arguments
///
/// * `secret_key` - A string slice that holds the secret key.
/// * `nonce` - A slice of 64 bit unsigned integers.
/// * `signature` - A string slice that holds the signature to verify.
///
/// # Examples
///
/// ```
/// let secret_key = "mysecretkey";
/// let nonce = [1, 2, 3];
/// let signature = "signhere";
/// assert!(verify_signature_nonce_range(secret_key, nonce, signature));
/// ```
fn verify_signature_nonce_range(secret_key: &str, nonce: &[u64], signature: &str) -> bool {
    let mut result = false;
    for n in nonce {
        if crypto::verify_signature(
            secret_key.as_bytes(),
            (*n).to_string().as_bytes(),
            signature,
        ) {
            result = true;
            break;
        }
    }
    result
}

async fn save_file(req: HttpRequest, mut payload: Multipart) -> ApiResult {
    let mut save_result: Result<(), io::Error> = Ok(());
    let max_size = 20 * 1024 * 1024; // 20mb
    
    // Define allowed MIME types
    let allowed_mime_types = vec![
        "image/jpeg",
        "image/png",
        "image/gif",
        "image/webp",
        "application/pdf",
        "text/plain",
        "application/json",
    ];

    let mut out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let secret_key = env::var("SECRET_KEY").expect("SECRET_KEY not set");

    let signature = get_header_value("X-Signature", &req)?.trim();
    debug!("[client] signature: {}", signature);
    let nonce_from_client = get_header_value("X-Nonce", &req)?.trim();
    let nonce = nonce::nonce();

    let calculated_signature =
        crypto::sign_message(secret_key.as_bytes(), &nonce.to_string().as_bytes());
    debug!("[server] signature: {}", calculated_signature);

    debug!(
        "NONCE: client <> server - {} <> {}",
        nonce_from_client, nonce
    );

    let nonce_range: [u64; 3] = [nonce - 1, nonce, nonce + 1];

    if !verify_signature_nonce_range(&secret_key, &nonce_range, signature) {
        return Err(ErrorBadRequest("Invalid signature.").into());
    }

    let dir_index = if let Ok(dir_index) = get_header_value("X-Dir-Index", &req) {
        debug!("client req dir_index: {}", dir_index);
        
        // Validate dir_index to prevent injection attacks
        if !dir_index.chars().all(|c| c.is_alphanumeric() || c == '_') 
            || dir_index.is_empty() 
            || dir_index.len() > 32 {
            return Err(ErrorBadRequest("Invalid directory index.").into());
        }
        
        out_dir = env::var(format!("OUT_DIR_{}", dir_index))
            .map_err(|_| ErrorBadRequest(format!("Unknown dir index: {}", dir_index)))?;
        
        // Validate the resolved directory path
        let out_dir_path = std::path::Path::new(&out_dir);
        if !out_dir_path.exists() || !out_dir_path.is_dir() {
            return Err(ErrorBadRequest("Invalid output directory.").into());
        }
        
        Some(dir_index)
    } else {
        None
    };

    let mut tmp_guard: Option<TempFileGuard> = None;
    let mut extension: Option<String> = None;
    let mut mime_type: Option<mime_guess::Mime> = None;
    let mut streamed_hash: Option<String> = None;
    let mut written_len: usize = 0;

    if let Ok(Some(mut field)) = payload.try_next().await {
        debug!("field: {:?}", &field);
        let content = field.content_disposition();
        let filename = content
            .get_filename()
            .ok_or_else(|| ErrorBadRequest("No filename in content disposition"))?;

        debug!("filename: {}", filename);

        // Validate filename to prevent path traversal attacks
        if filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || filename.starts_with('.')
            || filename.contains('\0')
            || filename.contains('%')
            || filename.is_empty()
            || filename.len() > 255
        {
            return Err(ErrorBadRequest("Invalid filename.").into());
        }

        let filename = filename.to_owned();

        if filename == "blob" {
            // get from header Content-type
            let content_type = field
                .content_type()
                .map(|m| m.essence_str())
                .unwrap_or_else(|| "image/jpg");
            debug!("content_type: {}", content_type);
            debug!("content_type.essence_str(): {}", content_type);
            mime_type = content_type.parse().ok();
        } else {
            mime_type = Some(mime_guess::from_path(&filename).first_or_octet_stream());
        }

        debug!("mime_type: {:?}", mime_type);

        // Validate MIME type
        let mime = mime_type
            .as_ref()
            .ok_or_else(|| ErrorBadRequest("Invalid or unsupported MIME type"))?;
        let mime_str = mime.essence_str();
        if !allowed_mime_types.contains(&mime_str) {
            return Err(ErrorBadRequest(format!("File type '{}' is not allowed", mime_str)).into());
        }

        let is_image = mime.type_().as_str() == "image";
        if !is_image {
            extension = Path::new(&filename)
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.to_string())
                .or_else(|| {
                    mime_guess::get_mime_extensions(mime)
                        .and_then(|ext| ext.first().map(|ext| ext.to_string()))
                });
            debug!("extension: {:?}", &extension);
        }

        let (tmp_path, mut f) = create_unique_temp_file(&out_dir)?;
        debug!("tmp_filepath_internal: {:?}", tmp_path);
        tmp_guard = Some(TempFileGuard::new(tmp_path));

        let mut length = 0usize;
        let mut hasher = Sha256::new();
        let mut head_buf: Vec<u8> = Vec::with_capacity(16);

        while let Some(chunk_res) = field.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    save_result = Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Failed to read upload stream: {}", e),
                    ));
                    break;
                }
            };

            length += chunk.len();
            if length > max_size {
                save_result = Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "File size exceeds 20 MB limit",
                ));
                break;
            }

            if let Err(e) = f.write_all(&chunk) {
                save_result = Err(e);
                break;
            }
            hasher.update(&chunk);

            if is_image && extension.is_none() {
                if head_buf.len() < 16 {
                    let need = (16 - head_buf.len()).min(chunk.len());
                    head_buf.extend_from_slice(&chunk[..need]);
                }
                if head_buf.len() >= 12 {
                    extension = Some(detect_allowed_image_extension(&head_buf)?.to_string());
                }
            }
        }

        if save_result.is_ok() {
            if is_image && extension.is_none() && length > 0 {
                extension = Some(detect_allowed_image_extension(&head_buf)?.to_string());
            }
            f.flush()?;
            f.sync_all()?;
            drop(f);
            streamed_hash = Some(hex::encode(hasher.finalize()));
            written_len = length;
        } else {
            drop(f);
        }
    }

    match save_result {
        Ok(_) => {
            if let Some(mut guard) = tmp_guard {
                let tmp_path = guard
                    .path()
                    .ok_or_else(|| ErrorBadRequest("No file uploaded"))?
                    .to_path_buf();

                if written_len == 0 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }

                let expected_hash = streamed_hash
                    .as_deref()
                    .ok_or_else(|| ErrorBadRequest("Empty file not allowed"))?;

                if expected_hash == EMPTY_SHA256 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }

                // Ensure the closed & synced temp file on disk matches what was streamed
                let metadata = std::fs::metadata(&tmp_path)?;
                if metadata.len() == 0 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }
                if metadata.len() != written_len as u64 {
                    return Err(actix_web::error::InternalError::new(
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Uploaded file size mismatch on disk",
                        ),
                        actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )
                    .into());
                }

                let ext = extension.unwrap_or_else(|| "jpg".to_string());
                let hash = move_by_hash(&tmp_path, &ext, expected_hash)?;
                guard.disarm();

                let mime_type = mime_type.map(|a| a.essence_str().to_owned());

                Ok(HttpResponse::Ok().json(json!({
                    "nonce": nonce,
                    "sha256": hash,
                    "extension": ext,
                    "mime_type": mime_type.unwrap_or_else(|| "application/octet-stream".to_string()),
                    "dindex": dir_index
                })))
            } else {
                Err(actix_error::ErrorBadRequest("No file uploaded").into())
            }
        }
        Err(e) => Err(actix_web::error::InternalError::new(
            e,
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))?,
    }
}

/// Verifies the on-disk SHA-256 hash against `expected_hash` (rejecting empty-input hashes)
/// and renames `src_path` to `{hash}.{extension}` in the same directory.
fn move_by_hash(src_path: &Path, extension: &str, expected_hash: &str) -> Result<String, io::Error> {
    if expected_hash == EMPTY_SHA256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Refusing to store file with empty-input hash",
        ));
    }

    let disk_hash = {
        let mut file = File::open(src_path)?;
        crypto::get_sha256_file(&mut file)?
    };

    if disk_hash == EMPTY_SHA256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Temporary file hashed to empty input on disk",
        ));
    }

    if disk_hash != expected_hash {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Uploaded file hash mismatch: expected {}, got {}",
                expected_hash, disk_hash
            ),
        ));
    }

    let mut new_path = src_path.to_path_buf();
    new_path.set_file_name(format!("{}.{}", disk_hash, extension));

    debug!("old_path: {:?}", src_path);
    debug!("new_path: {:?}", new_path);

    std::fs::rename(src_path, &new_path)?;

    Ok(disk_hash)
}

async fn get_nonce() -> ApiResult {
    let a_nonce = nonce::nonce();
    Ok(HttpResponse::Ok().body(a_nonce.to_string()))
}

// Rate limiting middleware
#[derive(Clone)]
pub struct RateLimitMiddleware {
    rate_limiter: RateLimiter,
}

impl RateLimitMiddleware {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            rate_limiter: RateLimiter::new(max_requests, window),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = RateLimitMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RateLimitMiddlewareService {
            service,
            rate_limiter: self.rate_limiter.clone(),
        }))
    }
}

pub struct RateLimitMiddlewareService<S> {
    service: S,
    rate_limiter: RateLimiter,
}

impl<S, B> Service<ServiceRequest> for RateLimitMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = actix_web::Error;
    type Future = Either<S::Future, Ready<Result<ServiceResponse<B>, actix_web::Error>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Err(e) = self.rate_limiter.check_rate_limit(&req) {
            return Either::Right(ready(Err(e)));
        }
        Either::Left(self.service.call(req))
    }
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Sets the port to listen to.
    #[arg(short, long, default_value = "8008")]
    port: u16,

    /// Sets the host to listen to.
    #[arg(long, default_value = "127.0.0.1")]
    listen: String,
}

#[actix_web::main]
async fn main() -> Result<()> {
    dotenv().expect(".env not found.");
    env_logger::init();

    println!(
        "\nWelcome to Rantang version {}\n",
        env!("CARGO_PKG_VERSION")
    );

    let args = Args::parse();

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");

    // check if exists and create if not
    if !Path::new(&out_dir).exists() {
        std::fs::create_dir_all(&out_dir).expect("Failed to create OUT_DIR");
    }

    let mut out_dir_count = 0;
    for (key, value) in env::vars() {
        if key.starts_with("OUT_DIR_") {
            let dir = value;
            // check if exists and create if not
            if !Path::new(&dir).exists() {
                std::fs::create_dir_all(&dir).expect(&format!("Failed to create {}", &dir));
            }
            out_dir_count += 1;
            debug!("out dir #{}: {}", out_dir_count, dir);
        }
    }
    debug!("total out dir: {}", out_dir_count);

    let cors_allow_all =
        env::var("CORS_ALLOW_ALL").ok().as_ref().map(|a| a.as_str()) == Some("true");

    let bind = format!("{}:{}", args.listen, args.port);
    println!("Listening on {}", bind);

    // Configure rate limiting: 10 requests per minute per IP
    let rate_limiter = RateLimitMiddleware::new(10, Duration::from_secs(60));

    if cors_allow_all {
        debug!("CORS_ALLOW_ALL is set to true. Allowing all origins.");
        HttpServer::new(move || {
            let cors = Cors::default()
                .allow_any_origin()
                .allow_any_header()
                .allow_any_method();
            App::new()
                .wrap(rate_limiter.clone())
                .wrap(cors)
                .wrap(middleware::Logger::default())
                .route("/get_nonce", web::get().to(get_nonce))
                // @deprecated: `/image` is deprecated, use `/upload` instead
                .route("/image", web::post().to(save_file))
                .route("/upload", web::post().to(save_file))
        })
        .bind(bind)?
        .run()
        .await?;
    } else {
        HttpServer::new(move || {
            App::new()
                .wrap(rate_limiter.clone())
                .wrap(middleware::Logger::default())
                .route("/get_nonce", web::get().to(get_nonce))
                // @deprecated: `/image` is deprecated, use `/upload` instead
                .route("/image", web::post().to(save_file))
                .route("/upload", web::post().to(save_file))
        })
        .bind(bind)?
        .run()
        .await?;
    }

    Ok(())
}
