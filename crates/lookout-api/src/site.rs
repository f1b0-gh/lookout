//! Public build assets; this module never serves investigation data.
use http::{Method, Request};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::Path,
};
use tokio::{io::AsyncWriteExt, net::TcpStream};

const MAX_FILES: usize = 256;
const MAX_ASSET: usize = 4 * 1024 * 1024;
const MAX_SITE: usize = 16 * 1024 * 1024;
struct Asset {
    bytes: Vec<u8>,
    content_type: &'static str,
}
/// Immutable public build loaded once, before listening. The trusted deployment
/// owner must keep the build directory unchanged during loading. Requests never
/// resolve filesystem paths or copy these asset bodies. Limits cover payload
/// bytes, not allocator overhead or the whole process.
pub struct StaticSite {
    assets: BTreeMap<String, Asset>,
}
impl StaticSite {
    pub fn load(directory: &Path) -> io::Result<Self> {
        if !directory.is_absolute()
            || directory.canonicalize()? != directory
            || !std::fs::symlink_metadata(directory)?.is_dir()
        {
            return Err(invalid());
        }
        let mut site = Self {
            assets: BTreeMap::new(),
        };
        let mut total = 0;
        site.insert(
            "/".into(),
            &directory.join("index.html"),
            "text/html; charset=utf-8",
            &mut total,
        )?;
        let assets = directory.join("_astro");
        let metadata = std::fs::symlink_metadata(&assets)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(invalid());
        }
        for entry in std::fs::read_dir(&assets)? {
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|_| invalid())?;
            if name.is_empty()
                || name.len() > 200
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(invalid());
            }
            let content_type = match Path::new(&name).extension().and_then(|s| s.to_str()) {
                Some("js") => "text/javascript; charset=utf-8",
                Some("css") => "text/css; charset=utf-8",
                Some("woff2") => "font/woff2",
                Some("woff") => "font/woff",
                Some("svg") => "image/svg+xml",
                Some("png") => "image/png",
                Some("jpg" | "jpeg") => "image/jpeg",
                Some("webp") => "image/webp",
                _ => return Err(invalid()),
            };
            site.insert(
                format!("/_astro/{name}"),
                &entry.path(),
                content_type,
                &mut total,
            )?;
        }
        Ok(site)
    }
    fn insert(
        &mut self,
        route: String,
        file: &Path,
        content_type: &'static str,
        total: &mut usize,
    ) -> io::Result<()> {
        let metadata = std::fs::symlink_metadata(file)?;
        if self.assets.len() >= MAX_FILES
            || !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > MAX_ASSET as u64
            || metadata.len() > (MAX_SITE - *total) as u64
        {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        let remaining = MAX_ASSET.min(MAX_SITE - *total);
        std::fs::File::open(file)?
            .take((remaining + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_ASSET || bytes.len() > MAX_SITE - *total {
            return Err(invalid());
        }
        *total += bytes.len();
        self.assets.insert(
            route,
            Asset {
                bytes,
                content_type,
            },
        );
        Ok(())
    }
    pub(crate) fn handles(path: &str) -> bool {
        path == "/" || path.starts_with("/_astro/")
    }
    pub(crate) async fn write_to(
        &self,
        request: Request<Vec<u8>>,
        mut stream: TcpStream,
        expected_host: &str,
    ) -> io::Result<()> {
        let mut hosts = request.headers().get_all("host").iter();
        let valid = hosts.next().and_then(|h| h.to_str().ok()) == Some(expected_host)
            && hosts.next().is_none()
            && request.uri().scheme().is_none()
            && request.uri().authority().is_none()
            && request.uri().query().is_none()
            && request.body().is_empty()
            && matches!(*request.method(), Method::GET | Method::HEAD);
        let asset = if valid {
            self.assets.get(request.uri().path())
        } else {
            None
        };
        let (status, content_type, bytes) = match asset {
            Some(asset) => ("200 OK", asset.content_type, asset.bytes.as_slice()),
            None => (
                "404 Not Found",
                "text/plain; charset=utf-8",
                &b"Not found"[..],
            ),
        };
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\nConnection: close\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: frame-ancestors 'none'; object-src 'none'; base-uri 'none'\r\n\r\n",
            bytes.len()
        );
        stream.write_all(header.as_bytes()).await?;
        if request.method() != Method::HEAD {
            stream.write_all(bytes).await?;
        }
        stream.shutdown().await
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or oversized static build",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    struct Build(std::path::PathBuf);
    impl Build {
        fn new() -> io::Result<Self> {
            let root = std::env::temp_dir().join(format!(
                "site-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(io::Error::other)?
                    .as_nanos()
            ));
            assert!(root.starts_with("/tmp/lookout/"));
            std::fs::create_dir(&root)?;
            std::fs::create_dir(root.join("_astro"))?;
            std::fs::write(
                root.join("index.html"),
                b"<!doctype html><title>Lookout</title>",
            )?;
            std::fs::write(root.join("_astro/app.hash.js"), b"console.log('build')")?;
            std::fs::write(root.join("private.txt"), b"must never be served")?;
            Ok(Self(root))
        }
    }
    impl Drop for Build {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn startup_refuses_a_missing_build() {
        assert!(StaticSite::load(Path::new("/not-a-lookout-build")).is_err());
    }

    #[test]
    fn startup_refuses_links_and_oversized_or_unexpected_assets() -> io::Result<()> {
        let build = Build::new()?;
        let file = build.0.join("_astro/app.hash.js");
        std::fs::remove_file(&file)?;
        std::os::unix::fs::symlink(build.0.join("private.txt"), &file)?;
        assert!(StaticSite::load(&build.0).is_err());
        std::fs::remove_file(&file)?;
        std::fs::File::create(&file)?.set_len((MAX_ASSET + 1) as u64)?;
        assert!(StaticSite::load(&build.0).is_err());
        std::fs::remove_file(&file)?;
        std::fs::write(build.0.join("_astro/private.json"), b"{}")?;
        assert!(StaticSite::load(&build.0).is_err());
        Ok(())
    }

    #[test]
    fn startup_bounds_file_count_and_total_loaded_bytes() -> io::Result<()> {
        let build = Build::new()?;
        for index in 0..MAX_FILES {
            std::fs::write(build.0.join(format!("_astro/asset-{index}.js")), b"")?;
        }
        assert!(StaticSite::load(&build.0).is_err());
        let build = Build::new()?;
        for index in 0..4 {
            std::fs::File::create(build.0.join(format!("_astro/asset-{index}.js")))?
                .set_len(MAX_ASSET as u64)?;
        }
        assert!(StaticSite::load(&build.0).is_err());
        Ok(())
    }

    async fn exchange(
        site: &StaticSite,
        method: &str,
        path: &str,
        host: &str,
    ) -> io::Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (stream, _) = listener.accept().await?;
        let request = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .body(Vec::<u8>::new())
            .map_err(io::Error::other)?;
        site.write_to(request, stream, "client.example").await?;
        let mut bytes = vec![];
        client.read_to_end(&mut bytes).await?;
        String::from_utf8(bytes).map_err(io::Error::other)
    }

    #[tokio::test]
    async fn only_loaded_assets_are_public_and_head_has_no_body() -> io::Result<()> {
        let build = Build::new()?;
        let site = StaticSite::load(&build.0)?;
        std::fs::write(build.0.join("index.html"), b"changed after load")?;
        let html = exchange(&site, "GET", "/", "client.example").await?;
        assert!(html.starts_with("HTTP/1.1 200"));
        assert!(html.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(html.ends_with("<!doctype html><title>Lookout</title>"));
        let head = exchange(&site, "HEAD", "/", "client.example").await?;
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.ends_with("\r\n\r\n"));
        let js = exchange(&site, "GET", "/_astro/app.hash.js", "client.example").await?;
        assert!(js.contains("Content-Type: text/javascript; charset=utf-8\r\n"));
        assert!(js.ends_with("console.log('build')"));
        for (method, path, host) in [
            ("GET", "/private.txt", "client.example"),
            ("GET", "/_astro/../private.txt", "client.example"),
            ("GET", "/_astro/%2e%2e/private.txt", "client.example"),
            ("GET", "/?token=x", "client.example"),
            ("GET", "/", "other.example"),
            ("POST", "/", "client.example"),
            ("GET", "/api/alerts", "client.example"),
        ] {
            let reply = exchange(&site, method, path, host).await?;
            assert!(!reply.starts_with("HTTP/1.1 200"));
            assert!(!reply.contains("must never be served"));
        }
        Ok(())
    }
}
