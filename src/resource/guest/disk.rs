use crate::{discovery::managed::CapturedGuest, model::Lxc};
use anyhow::{Context, Result, anyhow, ensure};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DiskEvidence {
    pub(crate) volume: String,
    pub(crate) size_gb: u64,
}

impl DiskEvidence {
    pub(crate) fn from_property(raw: &str) -> Result<Self> {
        Self::from_options(&options(raw)?)
    }

    pub(super) fn from_options(options: &BTreeMap<String, String>) -> Result<Self> {
        let volume = match (options.get("volume"), options.get("file")) {
            (Some(volume), None) | (None, Some(volume)) if concrete_volume(volume) => volume,
            _ => anyhow::bail!("expected one concrete storage volume ID, not a path or allocation"),
        };
        ensure!(
            !special_media(options) && options.get("media").is_none_or(|media| media == "disk"),
            "expected an ordinary disk, not special or unknown media"
        );
        let size = options.get("size").context("missing captured disk size")?;
        let size_gb = whole_gib(size)
            .context("disk size must represent a positive whole GiB in PVE units")?;
        Ok(Self {
            volume: volume.clone(),
            size_gb,
        })
    }

    pub(super) fn storage(&self) -> &str {
        self.volume.split_once(':').expect("validated volume ID").0
    }
}

/// A size-only adoption is valid only for a larger disk on the same storage.
pub(crate) fn rootfs_growth(local: &Lxc, captured: &CapturedGuest) -> Option<u64> {
    let disk = DiskEvidence::from_property(captured.config()["rootfs"].as_str()?).ok()?;
    (disk.storage() == local.rootfs.storage && disk.size_gb > local.rootfs.size_gb)
        .then_some(disk.size_gb)
}

pub(super) fn options(raw: &str) -> Result<BTreeMap<String, String>> {
    // Property parser errors can contain the offending key or value.
    let options =
        super::property::parse(raw).map_err(|_| anyhow!("malformed or duplicate disk property"))?;
    ensure!(
        !(options.contains_key("volume") && options.contains_key("file")),
        "expected one concrete storage volume ID, not conflicting sources"
    );
    Ok(options)
}

pub(super) fn special_media(options: &BTreeMap<String, String>) -> bool {
    options.get("media").is_some_and(|media| media == "cdrom")
        || ["volume", "file"].iter().any(|key| {
            options
                .get(*key)
                .is_some_and(|volume| volume.contains("cloudinit"))
        })
}

pub(crate) fn concrete_volume(value: &str) -> bool {
    let Some((store, name)) = value.split_once(':') else {
        return false;
    };
    !store.is_empty()
        && store.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !name.starts_with('/')
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        // A bare number is PVE's storage:SIZE allocation shorthand, not a volume ID.
        && name.parse::<f64>().is_err()
}

// PVE::JSONSchema::parse_size: no suffix means bytes; K/M/G/T and KiB/MiB/GiB/TiB
// are binary units. Never truncate the fractional part as PVE's byte parser can.
fn whole_gib(size: &str) -> Option<u64> {
    let (number, unit) = size.split_at(
        size.find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(size.len()),
    );
    let bytes_per_unit: u128 = match unit {
        "" => 1,
        "K" | "KiB" => 1 << 10,
        "M" | "MiB" => 1 << 20,
        "G" | "GiB" => 1 << 30,
        "T" | "TiB" => 1 << 40,
        _ => return None,
    };
    let (whole, fraction) = match number.split_once('.') {
        Some((whole, fraction))
            if !fraction.is_empty() && fraction.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (whole, fraction.trim_end_matches('0'))
        },
        Some(_) => return None,
        None => (number, ""),
    };
    // Even in TiB, a whole GiB is a multiple of 1/1024: at most 10 decimal places.
    if fraction.len() > 10 {
        return None;
    }
    let scale = 10_u128.pow(fraction.len() as u32);
    let fractional = if fraction.is_empty() {
        0
    } else {
        fraction.parse().ok()?
    };
    let numerator = whole
        .parse::<u128>()
        .ok()?
        .checked_mul(scale)?
        .checked_add(fractional)?;
    let scaled_bytes = numerator.checked_mul(bytes_per_unit)?;
    let divisor = (1_u128 << 30) * scale;
    if scaled_bytes == 0 || !scaled_bytes.is_multiple_of(divisor) {
        return None;
    }
    u64::try_from(scaled_bytes / divisor).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_only_exact_positive_whole_gib() {
        for (size, gib) in [
            ("1T", 1024),
            ("1.5TiB", 1536),
            ("0.00097656250T", 1),
            ("1024GiB", 1024),
            ("2048M", 2),
            ("1048576KiB", 1),
            ("1073741824", 1),
            ("18446744073709551615G", u64::MAX),
        ] {
            assert_eq!(whole_gib(size), Some(gib), "{size}");
        }
        for size in [
            "",
            "0G",
            "1",
            "1GB",
            "1GG",
            "1K",
            "1023MiB",
            "1.5G",
            "1.00000000001T",
            "1.G",
            ".5T",
            "1..0T",
            "1e3G",
            "18446744073709551616G",
            "340282366920938463463374607431768211455T",
        ] {
            assert_eq!(whole_gib(size), None, "{size}");
        }
    }

    #[test]
    fn requires_one_concrete_disk_and_unambiguous_size() {
        for source in [
            "data:201/disk.raw",
            "file=data:201/disk.raw",
            "volume=data:201/disk.raw",
        ] {
            let evidence = DiskEvidence::from_property(&format!("{source},size=1T")).unwrap();
            assert_eq!(evidence.volume, "data:201/disk.raw");
            assert_eq!(evidence.size_gb, 1024);
        }
        for raw in [
            "data:8,size=8G",
            "/dev/sda,size=1G",
            "data:../dev,size=1G",
            "size=1G",
            "data:a,file=data:b,size=1G",
            "data:a,volume=data:b,size=1G",
            "data:a,size=8G,size=16G",
            "data:a,media=cdrom,size=1G",
            "data:vm-201-cloudinit,size=1G",
        ] {
            assert!(DiskEvidence::from_property(raw).is_err(), "{raw}");
        }
    }
}
