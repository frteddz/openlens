use reqwest::Client;

#[derive(Clone)]
pub struct Ctx {
    pub http: Client,
}

impl Default for Ctx {
    fn default() -> Self {
        // rustls keeps the Linux build free of OpenSSL linking headaches.
        let http = Client::builder()
            .user_agent(concat!("openlens/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("failed to build http client");

        Self { http }
    }
}
