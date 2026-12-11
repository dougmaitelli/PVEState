use super::{MutationClient, Pve, PveMutationClient};
use crate::reconcile::ApiMethod;
use anyhow::{Context, Result};
use reqwest::{
    Certificate, Method, Url,
    blocking::Client,
    header::{ACCEPT, AUTHORIZATION, HeaderValue, USER_AGENT},
};
use serde::de::DeserializeOwned;
use std::{collections::BTreeMap, fs, marker::PhantomData, path::Path, time::Duration};

pub(super) struct JsonApiClient {
    endpoint: Url,
    base: Url,
    authorization: HeaderValue,
    http: Client,
}

pub(crate) struct Writer<Service> {
    transport: JsonApiClient,
    service: PhantomData<fn() -> Service>,
}

impl<Service> MutationClient<Service> for Writer<Service> {
    fn endpoint(&self) -> &str {
        self.transport.endpoint()
    }

    fn mutate(&self, method: ApiMethod, path: &str, data: &BTreeMap<String, String>) -> Result<()> {
        self.send(method, path, data)?;
        Ok(())
    }
}

impl PveMutationClient for Writer<Pve> {
    fn get(&self, path: &str) -> Result<serde_json::Value> {
        self.transport.get_data(path)
    }

    fn start_resize(&self, path: &str, data: &BTreeMap<String, String>) -> Result<String> {
        let response = self.send(ApiMethod::Put, path, data)?;
        let envelope = response
            .json::<Envelope<String>>()
            .map_err(|_| anyhow::anyhow!("invalid resize task response; outcome unknown"))?;
        require_data(envelope, path)
    }
}

impl<Service> Writer<Service> {
    fn send(
        &self,
        method: ApiMethod,
        path: &str,
        data: &BTreeMap<String, String>,
    ) -> Result<reqwest::blocking::Response> {
        let method = match method {
            ApiMethod::Post => Method::POST,
            ApiMethod::Put => Method::PUT,
            ApiMethod::Delete => Method::DELETE,
        };
        let api = &self.transport;
        Ok(api
            .http
            .request(method, api.url(path)?)
            .header(AUTHORIZATION, &api.authorization)
            .header(USER_AGENT, concat!("pvestate/", env!("CARGO_PKG_VERSION")))
            .form(data)
            .send()?
            .error_for_status()?)
    }
}

#[derive(serde::Deserialize)]
struct Envelope<T> {
    data: Option<T>,
}

impl JsonApiClient {
    pub(crate) fn new(
        endpoint: &Url,
        verify_tls: bool,
        ca_file: Option<&Path>,
        authorization: &str,
    ) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(!verify_tls);
        if let Some(path) = ca_file {
            let pem =
                fs::read(path).with_context(|| format!("read API CA file {}", path.display()))?;
            builder = builder.add_root_certificate(Certificate::from_pem(&pem)?);
        }
        let mut authorization = HeaderValue::from_str(authorization)
            .context("authorization value is not a valid HTTP header")?;
        authorization.set_sensitive(true);
        let base = Url::parse(&format!(
            "{}/api2/json/",
            endpoint.as_str().trim_end_matches('/')
        ))?;
        Ok(Self {
            endpoint: endpoint.clone(),
            base,
            authorization,
            http: builder.build()?,
        })
    }

    pub(crate) fn endpoint(&self) -> &str {
        self.endpoint.as_str().trim_end_matches('/')
    }

    pub(crate) fn get_data<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self
            .http
            .get(self.url(path)?)
            .header(AUTHORIZATION, &self.authorization)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, concat!("pvestate/", env!("CARGO_PKG_VERSION")))
            .send()?
            .error_for_status()?;
        require_data(response.json::<Envelope<T>>()?, path)
    }

    pub(super) fn into_writer<Service>(self) -> Writer<Service> {
        Writer {
            transport: self,
            service: PhantomData,
        }
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base
            .join(path.trim_start_matches('/'))
            .with_context(|| format!("invalid API path {path}"))
    }
}

fn require_data<T>(envelope: Envelope<T>, path: &str) -> Result<T> {
    envelope
        .data
        .with_context(|| format!("API response from {path} has no data field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_paths_remain_below_the_json_base() {
        let client = JsonApiClient::new(
            &Url::parse("https://pve.example:8006").unwrap(),
            true,
            None,
            "Token value",
        )
        .unwrap();

        assert_eq!(
            client.url("/nodes/pve/status").unwrap().as_str(),
            "https://pve.example:8006/api2/json/nodes/pve/status"
        );
    }

    #[test]
    fn rejects_header_injection_in_credentials() {
        let error = JsonApiClient::new(
            &Url::parse("https://pve.example:8006").unwrap(),
            true,
            None,
            "Token value\r\nInjected: yes",
        )
        .err()
        .unwrap();

        assert!(error.to_string().contains("valid HTTP header"));
    }

    #[test]
    fn missing_envelope_data_is_not_defaulted() {
        let envelope: Envelope<serde_json::Value> = serde_json::from_str("{}").unwrap();

        let error = require_data(envelope, "/version").unwrap_err();

        assert_eq!(
            error.to_string(),
            "API response from /version has no data field"
        );
    }
}
