use std::time::Duration;

use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};

use crate::config::S3Config;

pub async fn stage(config: &S3Config, data: Vec<u8>) -> Result<String, String> {
    let bucket = build_bucket(config)?;
    let credentials = Credentials::new(&config.access_key, &config.secret_key);
    let key = format!("nyx-copy/{}", uuid_like());

    let put = bucket.put_object(Some(&credentials), &key);
    let put_url = put.sign(Duration::from_secs(config.presign_ttl_secs));
    let client = reqwest::Client::new();
    let response = client
        .put(put_url)
        .header("content-length", data.len().to_string())
        .body(data)
        .send()
        .await
        .map_err(|error| format!("s3 put: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("s3 put: http {}", response.status()));
    }

    let get = bucket.get_object(Some(&credentials), &key);
    Ok(get
        .sign(Duration::from_secs(config.presign_ttl_secs))
        .to_string())
}

fn build_bucket(config: &S3Config) -> Result<Bucket, String> {
    let endpoint = config
        .endpoint
        .parse()
        .map_err(|error| format!("transfer.s3_endpoint: {error}"))?;
    let style = if config.path_style {
        UrlStyle::Path
    } else {
        UrlStyle::VirtualHost
    };
    Bucket::new(
        endpoint,
        style,
        config.bucket.clone(),
        config.region.clone(),
    )
    .map_err(|error| format!("transfer.s3_bucket: {error}"))
}

fn uuid_like() -> String {
    use rand_core::{OsRng, RngCore};
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or(0);
    let mut out = format!("{now:x}-");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> S3Config {
        S3Config {
            endpoint: "http://127.0.0.1:8333".to_string(),
            bucket: "nyx-transfer".to_string(),
            access_key: "key".to_string(),
            secret_key: "secret".to_string(),
            region: "us-east-1".to_string(),
            presign_ttl_secs: 300,
            path_style: true,
        }
    }

    #[test]
    fn build_bucket_rejects_a_bad_endpoint() {
        let mut config = test_config();
        config.endpoint = "not a url".to_string();
        assert!(build_bucket(&config).is_err());
    }

    #[test]
    fn build_bucket_accepts_a_path_style_endpoint() {
        assert!(build_bucket(&test_config()).is_ok());
    }

    #[test]
    fn uuid_like_keys_do_not_repeat() {
        assert_ne!(uuid_like(), uuid_like());
    }
}
