//! A tiny HTTP client: one GET, a size limit and a deadline.

use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(3);
const MAX_RESPONSE: u64 = 64 * 1024;

pub struct Response {
    head: String,
    pub body: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.head, name)
    }
}

/// Find a header by name in a block of `Name: value` lines.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
}

/// Fetch a page. Returns whatever arrived before the deadline or size limit.
pub async fn get(ip: Ipv4Addr, port: u16, path: &str) -> Option<Response> {
    get_within(DEADLINE, ip, port, path).await
}

async fn get_within(limit: Duration, ip: Ipv4Addr, port: u16, path: &str) -> Option<Response> {
    let request = format!("GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n");
    let mut bytes = Vec::new();
    let exchange = async {
        let mut stream = TcpStream::connect((ip, port)).await?;
        stream.write_all(request.as_bytes()).await?;
        stream.take(MAX_RESPONSE).read_to_end(&mut bytes).await
    };
    // Some servers never close the connection, so a timeout is fine.
    let _ = timeout(limit, exchange).await;

    let text = String::from_utf8_lossy(&bytes);
    if !text.starts_with("HTTP/") {
        return None;
    }
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((&text, ""));
    Some(Response {
        head: head.to_string(),
        body: body.to_string(),
    })
}

/// Split a plain `http://1.2.3.4:80/path` URL. Host names, IPv6 and HTTPS
/// aren't supported.
pub fn split_url(url: &str) -> Option<(Ipv4Addr, u16, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = match rest.find('/') {
        Some(slash) => rest.split_at(slash),
        None => (rest, "/"),
    };
    let (ip, port) = match host.split_once(':') {
        Some((ip, port)) => (ip, port.parse().ok()?),
        None => (host, 80),
    };
    let is_safe = !path.contains(|c: char| c.is_control() || c.is_whitespace());
    is_safe.then_some((ip.parse().ok()?, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn splits_urls() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(
            split_url("http://192.168.1.1:49152/device.xml"),
            Some((ip, 49152, "/device.xml"))
        );
        assert_eq!(split_url("http://192.168.1.1"), Some((ip, 80, "/")));
        assert_eq!(split_url("http://[fd00::1]:80/x"), None);
        assert_eq!(split_url("https://192.168.1.1/"), None);
        assert_eq!(split_url("http://192.168.1.1/a b"), None);
    }

    #[test]
    fn finds_headers_in_any_case() {
        let head = "HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0\r\nST:upnp:rootdevice\r\nEXT:";
        assert_eq!(header(head, "Server"), Some("Linux UPnP/1.0"));
        assert_eq!(header(head, "st"), Some("upnp:rootdevice"));
        assert_eq!(header(head, "ext"), None);
        assert_eq!(header(head, "location"), None);
    }

    /// Serves one canned response and optionally keeps the connection open.
    async fn serve(response: &'static [u8], hang: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 1024]).await;
            stream.write_all(response).await.unwrap();
            if hang {
                std::future::pending::<()>().await;
            }
        });
        port
    }

    #[tokio::test]
    async fn fetches_a_page() {
        let port = serve(b"HTTP/1.0 200 OK\r\nServer: test\r\n\r\nhello", false).await;
        let response = get(Ipv4Addr::LOCALHOST, port, "/").await.unwrap();
        assert_eq!(response.header("server"), Some("test"));
        assert_eq!(response.body, "hello");
    }

    #[tokio::test]
    async fn uses_what_arrived_before_the_deadline() {
        let port = serve(b"HTTP/1.1 200 OK\r\nServer: slow\r\n\r\n", true).await;
        let limit = Duration::from_millis(300);
        let response = get_within(limit, Ipv4Addr::LOCALHOST, port, "/").await;
        assert_eq!(response.unwrap().header("server"), Some("slow"));
    }

    #[tokio::test]
    async fn ignores_other_protocols() {
        let port = serve(b"SSH-2.0-OpenSSH_9.9\r\n", false).await;
        assert!(get(Ipv4Addr::LOCALHOST, port, "/").await.is_none());
    }
}
