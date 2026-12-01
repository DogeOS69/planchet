use planchet_transport::{BasicAuth, Error, HttpConfig, HttpTransport};

fn builders() -> Vec<reqwest::ClientBuilder> {
    vec![
        reqwest::Client::builder(),
        reqwest::Client::builder().no_proxy(),
        reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all("http://127.0.0.1:9").unwrap()),
        reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::https("http://127.0.0.1:9").unwrap()),
        #[cfg(unix)]
        reqwest::Client::builder().unix_socket("/planchet-constructor-only.sock"),
    ]
}

// These tests never build/send a request, resolve DNS, or open a listener/socket.
// The fixture feature selects the actual reqwest graph, not a mocked capability.
#[test]
fn configured_https_requires_compiled_tls_for_every_connection_route() {
    for builder in builders() {
        #[cfg(feature = "application-tls")]
        let builder = builder.use_rustls_tls().tls_built_in_root_certs(false);

        let result = HttpTransport::with_client_builder(
            builder,
            "https://url-user:url-password@constructor.invalid/wallet/private?token=private#private"
                .parse()
                .unwrap(),
            Some(BasicAuth::new("explicit:user", "private-password")),
            HttpConfig::default(),
        );
        #[cfg(feature = "application-tls")]
        assert!(result.is_ok(), "{result:?}");
        #[cfg(not(feature = "application-tls"))]
        {
            let error = result.unwrap_err();
            assert_eq!(
                error,
                Error::InvalidConfiguration(
                    "HTTPS requires an application-enabled reqwest TLS backend"
                )
            );
            let diagnostic = format!("{error:?} {error}");
            for secret in ["url-user", "url-password", "constructor.invalid", "private"] {
                assert!(!diagnostic.contains(secret));
            }
        }
    }
}

#[test]
fn configured_http_remains_available_for_every_connection_route() {
    for builder in builders() {
        HttpTransport::with_client_builder(
            builder,
            "http://constructor.invalid/wallet/main?rpc=1"
                .parse()
                .unwrap(),
            None,
            HttpConfig::default(),
        )
        .unwrap();
    }
    assert_eq!(
        HttpTransport::with_client_builder(
            reqwest::Client::builder(),
            "ftp://constructor.invalid/".parse().unwrap(),
            None,
            HttpConfig::default(),
        )
        .unwrap_err(),
        Error::InvalidConfiguration("endpoint must use http or https and have a host")
    );
}

#[test]
fn strict_constructor_still_rejects_https_even_when_application_enables_tls() {
    assert_eq!(
        HttpTransport::new(
            "https://constructor.invalid/wallet/main",
            None,
            HttpConfig::default(),
        )
        .unwrap_err(),
        Error::UnsupportedScheme
    );
    HttpTransport::new(
        "http://constructor.invalid/wallet/main",
        None,
        HttpConfig::default(),
    )
    .unwrap();
}

#[cfg(feature = "application-tls")]
#[test]
fn application_tls_configuration_errors_are_not_discarded() {
    // An unrecognized preconfigured backend must still fail final client build;
    // the capability check must not substitute its disposable/default builder.
    let error = HttpTransport::with_client_builder(
        reqwest::Client::builder().use_preconfigured_tls(()),
        "https://constructor.invalid/".parse().unwrap(),
        None,
        HttpConfig::default(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        Error::InvalidConfiguration("HTTP client initialization failed")
    );
}
