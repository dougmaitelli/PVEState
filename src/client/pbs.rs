use super::{
    PbsClient,
    transport::{JsonApiClient, Writer},
};
use crate::settings::{ApiCredential, PbsSettings};
use anyhow::Result;
use serde_json::Value;

pub(crate) struct Pbs {
    transport: JsonApiClient,
}

impl Pbs {
    pub(crate) fn discovery(settings: &PbsSettings) -> Result<Self> {
        Ok(Self {
            transport: Self::transport(settings, settings.discovery_credential()?)?,
        })
    }

    pub(crate) fn mutation(settings: &PbsSettings) -> Result<Writer<Self>> {
        Ok(Self::transport(settings, settings.mutation_credential()?)?.into_writer())
    }

    fn transport(settings: &PbsSettings, credential: &ApiCredential) -> Result<JsonApiClient> {
        JsonApiClient::new(
            &settings.endpoint,
            settings.verify_tls,
            settings.ca_file.as_deref(),
            &format!("PBSAPIToken {}:{}", credential.id, credential.secret),
        )
    }
}

impl PbsClient for Pbs {
    fn endpoint(&self) -> &str {
        self.transport.endpoint()
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.transport.get_data(path)
    }
}
