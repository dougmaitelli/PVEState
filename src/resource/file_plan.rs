use crate::{
    discovery::CapturedText,
    reconcile::{Domain, ManagedFile, Operation, ResourceId},
    resource::{firewall, network},
};

pub(crate) fn operation(
    current: Option<CapturedText<'_>>,
    identity: (Domain, &str),
    target: ManagedFile,
    wanted: String,
    operations: &mut Vec<Operation>,
) {
    let (domain, resource) = identity;
    let current_text = current.as_ref().map_or("", |file| file.content.as_str());
    let differs = if domain == Domain::Firewall {
        firewall::render::semantic(&wanted) != firewall::render::semantic(current_text)
    } else {
        network::render::semantic_lines(&wanted) != network::render::semantic_lines(current_text)
    };
    if differs {
        let resource = ResourceId::parse(resource);
        let before_sha256 = current.as_ref().map(|file| file.sha256.to_owned());
        operations.push(Operation::WriteFile {
            domain,
            resource,
            target,
            content: wanted,
            before_content: current.map(|file| file.content),
            before_sha256,
        });
    }
}

pub(crate) fn deletion(
    current: CapturedText<'_>,
    identity: (Domain, &str),
    target: ManagedFile,
    operations: &mut Vec<Operation>,
) {
    let domain = identity.0;
    let resource = ResourceId::parse(identity.1);
    operations.push(Operation::DeleteFile {
        domain,
        resource,
        target,
        before_sha256: current.sha256.to_owned(),
        before_content: current.content,
    });
}
