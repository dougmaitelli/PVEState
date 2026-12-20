use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, str::FromStr};

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
        pub(crate) enum $name { $(#[serde(rename=$value)] $variant),+ }
        impl fmt::Display for $name { fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { f.write_str(match self {$(Self::$variant=>$value),+}) } }
        impl FromStr for $name { type Err=anyhow::Error; fn from_str(value:&str)->Result<Self,Self::Err>{match value{$($value=>Ok(Self::$variant)),+,_=>anyhow::bail!("unsupported {} `{value}`",stringify!($name))}} }
    };
}

string_enum!(FirewallDirection { In => "IN", Out => "OUT", Group => "GROUP" });
string_enum!(FirewallAction { Accept => "ACCEPT", Drop => "DROP", Reject => "REJECT", Return => "RETURN" });
string_enum!(FirewallProtocol { Tcp => "tcp", Udp => "udp", Icmp => "icmp", Icmpv6 => "icmpv6", Esp => "esp", Ah => "ah" });
string_enum!(FirewallLogLevel { NoLog => "nolog", Emergency => "emerg", Alert => "alert", Critical => "crit", Error => "err", Warning => "warning", Notice => "notice", Info => "info", Debug => "debug" });

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallPolicy {
    pub(crate) enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) log_level_in: Option<FirewallLogLevel>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) options: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) aliases: Vec<FirewallAlias>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ip_sets: Vec<FirewallIpSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) security_groups: Vec<FirewallSecurityGroup>,
    #[serde(default)]
    pub(crate) rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallAlias {
    pub(crate) name: String,
    pub(crate) network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallIpSet {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) entries: Vec<FirewallIpSetEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallIpSetEntry {
    pub(crate) network: String,
    #[serde(default)]
    pub(crate) nomatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallSecurityGroup {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirewallRule {
    #[serde(default = "yes")]
    pub(crate) enabled: bool,
    pub(crate) direction: FirewallDirection,
    pub(crate) action: FirewallAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) macro_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol: Option<FirewallProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) destination: Option<String>,
    #[serde(default, with = "port", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<port::FirewallPort>")]
    pub(crate) source_port: Option<String>,
    #[serde(default, with = "port", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<port::FirewallPort>")]
    pub(crate) destination_port: Option<String>,
    #[serde(default = "no_log")]
    pub(crate) log: FirewallLogLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comment: Option<String>,
}

// Native rules use one token for both numbers and Proxmox port expressions.
mod port {
    use schemars::JsonSchema;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize, JsonSchema)]
    #[serde(untagged)]
    pub(super) enum FirewallPort {
        Number(u16),
        Expression(String),
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        Ok(
            Option::<FirewallPort>::deserialize(deserializer)?.map(|port| match port {
                FirewallPort::Number(number) => number.to_string(),
                FirewallPort::Expression(text) => text,
            }),
        )
    }

    pub(super) fn serialize<S: Serializer>(
        port: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        // Keep noncanonical tokens (e.g. leading zeros) byte-for-byte on replan.
        if let Some(text) = port
            && !text.starts_with('+')
            && (text == "0" || !text.starts_with('0'))
            && let Ok(number) = text.parse::<u16>()
        {
            return serializer.serialize_u16(number);
        }
        port.serialize(serializer)
    }
}

fn yes() -> bool {
    true
}

fn no_log() -> FirewallLogLevel {
    FirewallLogLevel::NoLog
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_round_trip_without_reinterpreting_expressions() {
        for (input, expected) in [
            ("443", serde_json::json!(443)),
            ("'443'", serde_json::json!(443)),
            ("'00443'", serde_json::json!("00443")),
            ("'8000:8010'", serde_json::json!("8000:8010")),
            ("'80,443'", serde_json::json!("80,443")),
            ("https", serde_json::json!("https")),
        ] {
            let yaml = format!(
                "direction: IN\naction: ACCEPT\nsource_port: {input}\ndestination_port: null"
            );
            let rule: FirewallRule = yaml_serde::from_str(&yaml).unwrap();
            let value = serde_json::to_value(rule).unwrap();
            assert_eq!(value["source_port"], expected);
            assert!(value.get("destination_port").is_none());
        }
        for invalid in ["-1", "65536", "1.5", "true"] {
            let yaml = format!("direction: IN\naction: ACCEPT\ndestination_port: {invalid}");
            assert!(yaml_serde::from_str::<FirewallRule>(&yaml).is_err());
        }
    }

    #[test]
    fn rejects_unknown_firewall_vocabulary() {
        assert!(yaml_serde::from_str::<FirewallDirection>("SIDEWAYS").is_err());
        assert!(yaml_serde::from_str::<FirewallAction>("ALLOW").is_err());
        assert!(yaml_serde::from_str::<FirewallProtocol>("made-up").is_err());
        assert!(yaml_serde::from_str::<FirewallLogLevel>("verbose").is_err());
    }
}
