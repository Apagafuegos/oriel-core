use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ServerUrlError {
    #[error("not the address of a server")]
    Invalid,
    /// Without encryption, only this device itself is allowed.
    #[error("the server needs https")]
    Insecure,
}

/// The origin of the server that the user typed. Without a scheme, it is
/// `https`.
pub fn parse_server_url(text: &str) -> Result<String, ServerUrlError> {
    let typed = text.trim();
    let url = if typed.contains("://") {
        Url::parse(typed)
    } else {
        Url::parse(&format!("https://{typed}"))
    }
    .map_err(|_| ServerUrlError::Invalid)?;
    // Ignoring the rest would send requests to somewhere unexpected.
    let is_origin = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    let is_loopback = match url.host().ok_or(ServerUrlError::Invalid)? {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    };
    match url.scheme() {
        _ if !is_origin => Err(ServerUrlError::Invalid),
        "https" => Ok(url.origin().ascii_serialization()),
        "http" if is_loopback => Ok(url.origin().ascii_serialization()),
        "http" => Err(ServerUrlError::Insecure),
        _ => Err(ServerUrlError::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_origins_only() {
        let ok = |text: &str, origin: &str| {
            assert_eq!(parse_server_url(text).as_deref(), Ok(origin), "{text}");
        };
        ok(" vault.example.com ", "https://vault.example.com");
        ok(
            "https://Vault.example.com:8443/",
            "https://vault.example.com:8443",
        );
        ok("http://localhost:8080", "http://localhost:8080");
        ok("http://127.0.0.1:8080", "http://127.0.0.1:8080");
        for text in [
            "",
            "https://",
            "ftp://a.example",
            "a.example/x",
            "a.example?x",
            "u@a.example",
        ] {
            assert_eq!(
                parse_server_url(text),
                Err(ServerUrlError::Invalid),
                "{text}"
            );
        }
        for text in ["http://a.example", "http://192.168.1.5"] {
            assert_eq!(
                parse_server_url(text),
                Err(ServerUrlError::Insecure),
                "{text}"
            );
        }
    }
}
