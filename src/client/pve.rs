use super::{
    PveClient,
    transport::{JsonApiClient, Writer},
};
use crate::settings::{ApiCredential, PveSettings};
use anyhow::Result;
use serde_json::Value;

pub(crate) struct Pve {
    transport: JsonApiClient,
}

impl Pve {
    pub(crate) fn discovery(settings: &PveSettings) -> Result<Self> {
        Ok(Self {
            transport: Self::transport(settings, settings.discovery_credential()?)?,
        })
    }

    pub(crate) fn mutation(settings: &PveSettings) -> Result<Writer<Self>> {
        Ok(Self::transport(settings, settings.mutation_credential()?)?.into_writer())
    }

    fn transport(settings: &PveSettings, credential: &ApiCredential) -> Result<JsonApiClient> {
        JsonApiClient::new(
            &settings.endpoint,
            settings.verify_tls,
            settings.ca_file.as_deref(),
            &format!("PVEAPIToken={}={}", credential.id, credential.secret),
        )
    }
}

impl PveClient for Pve {
    fn endpoint(&self) -> &str {
        self.transport.endpoint()
    }
    fn get(&self, path: &str) -> Result<Value> {
        self.transport.get_data(path)
    }
}
