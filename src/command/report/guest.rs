use super::{field, section};
use crate::{
    discovery::managed::CapturedGuest,
    model::{DiskInterface, EfiSlot, GuestKind},
    resource::guest::disk::concrete_volume,
    utility::{property_string, shell::clean},
};
use serde_json::Value;
use std::fmt::Write;

fn memory(mib: u64) -> String {
    if mib != 0 && mib.is_multiple_of(1024) {
        format!("{} GiB", mib / 1024)
    } else {
        format!("{mib} MiB")
    }
}

fn cores(count: u64) -> String {
    format!("{count} core{}", if count == 1 { "" } else { "s" })
}

fn os(name: &str) -> &str {
    match name {
        "ubuntu" => "Ubuntu",
        "debian" => "Debian",
        "alpine" => "Alpine",
        "centos" => "CentOS",
        "fedora" => "Fedora",
        "archlinux" => "Arch Linux",
        "opensuse" => "openSUSE",
        _ => name,
    }
}

// Keep the captured precision: e.g. 1.5G must not become 1 GiB.
fn size(raw: &str) -> Option<String> {
    let (number, suffix) = raw.split_at(
        raw.find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(raw.len()),
    );
    let unit = match suffix {
        "" => "B",
        "K" | "KiB" => "KiB",
        "M" | "MiB" => "MiB",
        "G" | "GiB" => "GiB",
        "T" | "TiB" => "TiB",
        "P" | "PiB" => "PiB",
        _ => return None,
    };
    if number.is_empty()
        || number.starts_with('.')
        || number.ends_with('.')
        || number.matches('.').count() > 1
    {
        return None;
    }
    Some(format!("{number} {unit}"))
}

// Select only storage identifiers, sizes and mount paths, never unrelated
// property-string options (including on unsupported devices).
fn captured_storage(raw: &str, mount: bool) -> Option<String> {
    let parsed = property_string::parse(raw).ok()?;
    let props = parsed.keyed;
    let source = match (
        parsed.positional.as_slice(),
        props.get("volume"),
        props.get("file"),
    ) {
        ([source], None, None) | ([], Some(source), None) | ([], None, Some(source)) => *source,
        _ => return None,
    };
    let mut text = if concrete_volume(source) {
        let (store, _) = source.split_once(':')?;
        match props.get("size") {
            Some(value) => format!("{} · {store}", size(value)?),
            None => store.to_owned(),
        }
    } else if source.starts_with('/') {
        source.to_owned()
    } else {
        return None;
    };
    if mount {
        let target = props.get("mp").filter(|p| p.starts_with('/'))?;
        write!(text, " · {target}").unwrap();
    }
    if props.get("media") == Some(&"cdrom") {
        text.push_str(" · CD-ROM");
    }
    Some(text)
}

pub(crate) fn discovered(guest: &CapturedGuest) {
    let config = guest.config();
    print!("    ");
    if let Some(name) = config["ostype"].as_str() {
        print!("{} · ", clean(os(name)));
    }
    if guest.reference.kind == GuestKind::Qemu
        && let Some(sockets) = config["sockets"].as_u64().filter(|n| *n > 1)
    {
        print!("{sockets} sockets × ");
    }
    println!(
        "{} · {} RAM",
        cores(guest.cores.into()),
        memory(guest.memory_mb.into())
    );
    let show = |label: &str, value: &Value, mount| {
        let text = value.as_str().and_then(|raw| captured_storage(raw, mount));
        field(label, text.as_deref().unwrap_or("details unavailable"));
    };
    let lxc = guest.reference.kind == GuestKind::Lxc;
    if lxc && let Some(root) = config.get("rootfs") {
        show("Root disk", root, false);
    }
    for (slot, value) in slots(config) {
        if !slot.ends_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        if lxc {
            if slot
                .strip_prefix("mp")
                .is_some_and(|n| n.parse::<u8>().is_ok())
            {
                show(&format!("Mount {slot}"), value, true);
            }
        } else if slot.parse::<DiskInterface>().is_ok() || slot.parse::<EfiSlot>().is_ok() {
            show(slot, value, false);
        }
    }
}

fn yes_no(value: &Value) -> &'static str {
    match value.as_bool() {
        Some(true) => "Yes",
        Some(false) => "No",
        None => "Unknown",
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("—")
}

fn slots(data: &Value) -> impl Iterator<Item = (&String, &Value)> {
    data.as_object().into_iter().flatten()
}

fn disk_summary(disk: &Value) -> String {
    let store = text(&disk["storage"]);
    match disk["size_gb"].as_u64() {
        Some(gib) => format!("{store} · {gib} GiB"),
        None => store.to_owned(),
    }
}

fn storage(data: &Value) {
    section("Storage");
    if let Some(root) = data.get("rootfs") {
        field("rootfs", disk_summary(root));
    }
    for (slot, mount) in slots(&data["mount_points"]) {
        let source = match mount.get("volume") {
            Some(volume) => {
                let size = size(text(&mount["size"]));
                format!("{} · {}", text(volume), size.as_deref().unwrap_or("—"))
            },
            None => text(&mount["source"]).to_owned(),
        };
        field(
            &clean(slot),
            format_args!(
                "{source} → {} · PVE backup: {}",
                text(&mount["target"]),
                yes_no(&mount["backed_up_by_pve"])
            ),
        );
    }
    for (slot, disk) in slots(&data["disks"]) {
        field(
            &clean(slot),
            format_args!(
                "{} · Discard: {}",
                disk_summary(disk),
                yes_no(&disk["discard"])
            ),
        );
    }
    for (slot, disk) in slots(&data["efi_disks"]) {
        field(
            &clean(slot),
            format_args!(
                "{} · Pre-enrolled keys: {}",
                text(&disk["storage"]),
                yes_no(&disk["pre_enrolled_keys"])
            ),
        );
    }
}

fn networks(data: &Value) {
    let Some(nics) = data["networks"].as_object().filter(|n| !n.is_empty()) else {
        return;
    };
    section("Networks");
    for (slot, nic) in nics {
        let mut summary = format!(
            "{} · {} · {}",
            text(nic.get("name").unwrap_or(&nic["model"])),
            text(&nic["mac"]),
            text(&nic["bridge"])
        );
        if let Some(vlan) = nic["vlan"].as_u64() {
            write!(summary, " · VLAN {vlan}").unwrap();
        }
        write!(summary, " · Firewall: {}", yes_no(&nic["firewall"])).unwrap();
        field(&clean(slot), summary);
        for (key, gateway, label) in [("ipv4", "gateway4", "IPv4"), ("ipv6", "gateway6", "IPv6")] {
            if let Some(address) = nic[key].as_str() {
                field(label, address);
            }
            if let Some(address) = nic[gateway].as_str() {
                field(&format!("{label} gateway"), address);
            }
        }
    }
}

pub(crate) fn imported(data: &Value) {
    if let Some(name) = data["os"].as_str() {
        field("OS", os(name));
    }
    if let Some(count) = data["cores"].as_u64() {
        field("CPU", cores(count));
    } else if let Some(cpu) = data.get("cpu") {
        if let (Some(sockets), Some(count)) = (cpu["sockets"].as_u64(), cpu["cores"].as_u64()) {
            field(
                "CPU",
                format_args!(
                    "{} · {sockets} socket{} × {}",
                    text(&cpu["type"]),
                    if sockets == 1 { "" } else { "s" },
                    cores(count)
                ),
            );
        }
        field("Machine", text(&data["machine"]));
        field("BIOS", text(&data["bios"]));
        field("QEMU guest agent", yes_no(&data["qemu_guest_agent"]));
    }
    for (key, label) in [("memory_mb", "Memory"), ("swap_mb", "Swap")] {
        if let Some(mib) = data[key].as_u64() {
            field(label, memory(mib));
        }
    }
    if let Some(flag) = data.get("unprivileged") {
        field("Unprivileged", yes_no(flag));
    }
    let start = &data["start"];
    field("Start on boot", yes_no(&start["onboot"]));
    if let Some(order) = start["order"].as_u64() {
        field("Startup order", order);
    }
    if let Some(delay) = start["delay_seconds"].as_u64() {
        field("Startup delay", format_args!("{delay} s"));
    }
    if data.get("options").is_some() {
        field("Options", "Included · values withheld");
    }
    storage(data);
    networks(data);
    if let Some(devices) = data["usb_devices"].as_object().filter(|d| !d.is_empty()) {
        section("USB passthrough");
        for (slot, usb) in devices {
            field(&clean(slot), text(&usb["host"]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_summary_preserves_precision_and_omits_opaque_options() {
        assert_eq!(memory(1536), "1536 MiB");
        assert_eq!(
            captured_storage("Data:vm-1-disk-0,mp=/srv,size=1.5G,future=private", true).as_deref(),
            Some("1.5 GiB · Data · /srv")
        );
        assert_eq!(
            captured_storage("/host,mp=/guest", true).as_deref(),
            Some("/host · /guest")
        );
        assert_eq!(
            captured_storage("volume=Data:a,file=Other:b,size=2G", false),
            None
        );
    }
}
