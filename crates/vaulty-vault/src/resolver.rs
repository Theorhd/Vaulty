use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::{SecretNamespace, SecretStore, VaultError};

const SECRET_SCHEME: &str = "secret://";
const INFRA_PREFIX: &str = "secret://infra/";

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

/// Scans `input` for `secret://` references, invoking `on_ref` with the literal
/// segment preceding each reference and the parsed `infra` key. Returns the
/// trailing literal tail after the final reference.
fn visit_infra_refs<'a, F>(input: &'a str, mut on_ref: F) -> Result<&'a str, VaultError>
where
    F: FnMut(&'a str, &'a str) -> Result<(), VaultError>,
{
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel;
        let rest = &input[start..];

        let Some(after_infra) = rest.strip_prefix(INFRA_PREFIX) else {
            let token_end = rest
                .find(|c: char| c.is_whitespace() || c == '@' || c == ',' || c == '"')
                .unwrap_or(rest.len());
            return Err(VaultError::ForbiddenReference(
                rest[..token_end].to_string(),
            ));
        };

        let key_len = after_infra
            .char_indices()
            .take_while(|(_, c)| is_key_char(*c))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if key_len == 0 {
            return Err(VaultError::InvalidReference(
                "empty key after secret://infra/".into(),
            ));
        }

        let key = &after_infra[..key_len];
        on_ref(&input[cursor..start], key)?;
        cursor = start + INFRA_PREFIX.len() + key_len;
    }

    Ok(&input[cursor..])
}

/// Collects all `secret://infra/<key>` keys referenced in `input`.
///
/// Returns `VaultError::ForbiddenReference` for any `secret://` reference
/// outside the `infra` namespace and `VaultError::InvalidReference` if a
/// `secret://infra/` prefix has an empty key.
pub fn collect_infra_references(input: &str) -> Result<Vec<String>, VaultError> {
    let mut keys = Vec::new();
    visit_infra_refs(input, |_, key| {
        keys.push(key.to_string());
        Ok(())
    })?;
    Ok(keys)
}

/// Resolves all `secret://infra/<key>` references in `input` against `store`.
///
/// Non-infra `secret://` references are rejected with
/// `VaultError::ForbiddenReference` to preserve namespace isolation.
pub fn resolve_infra_string(
    store: &dyn SecretStore,
    input: &str,
) -> Result<Zeroizing<String>, VaultError> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let tail = visit_infra_refs(input, |prefix, key| {
        out.push_str(prefix);
        let secret = store.get(SecretNamespace::Infra, key)?;
        out.push_str(&secret);
        Ok(())
    })?;
    out.push_str(tail);
    Ok(out)
}

/// Resolves all `secret://infra/<key>` references across every value in `map`.
pub fn resolve_infra_map(
    store: &dyn SecretStore,
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Zeroizing<String>>, VaultError> {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), resolve_infra_string(store, v)?);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::InMemorySecretStore;

    #[test]
    fn resolves_direct_and_embedded_infra_secret_references() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "github_token",
                Zeroizing::new("ghp_abc".into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "linear_api_key",
                Zeroizing::new("lin_xyz".into()),
            )
            .unwrap();

        assert_eq!(
            resolve_infra_string(&store, "secret://infra/github_token")
                .unwrap()
                .as_str(),
            "ghp_abc"
        );
        assert_eq!(
            resolve_infra_string(&store, "Bearer secret://infra/linear_api_key")
                .unwrap()
                .as_str(),
            "Bearer lin_xyz"
        );
        assert_eq!(
            resolve_infra_string(&store, "plain-value")
                .unwrap()
                .as_str(),
            "plain-value"
        );
    }

    #[test]
    fn forbids_user_namespace_in_server_config_references() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::User,
                "NUMEROS_CB_1",
                Zeroizing::new("432423433234".into()),
            )
            .unwrap();

        assert!(matches!(
            resolve_infra_string(&store, "secret://user/NUMEROS_CB_1"),
            Err(VaultError::ForbiddenReference(_))
        ));
        assert!(matches!(
            collect_infra_references("Bearer secret://user/NUMEROS_CB_1"),
            Err(VaultError::ForbiddenReference(_))
        ));
    }

    #[test]
    fn collects_references_and_errors_on_empty_key_or_missing_secret() {
        let refs = collect_infra_references("https://u:secret://infra/db_pass@host/db").unwrap();
        assert_eq!(refs, vec!["db_pass".to_string()]);

        assert!(matches!(
            collect_infra_references("secret://infra/"),
            Err(VaultError::InvalidReference(_))
        ));

        let store = InMemorySecretStore::unlocked();
        assert!(matches!(
            resolve_infra_string(&store, "secret://infra/missing"),
            Err(VaultError::NotFound {
                namespace: "infra",
                ..
            })
        ));
    }

    #[test]
    fn resolves_and_collects_multiple_references_in_single_string() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "db_user",
                Zeroizing::new("alice".into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "db_pass.v1-prod",
                Zeroizing::new("s3cr3t".into()),
            )
            .unwrap();

        let template =
            "postgres://secret://infra/db_user:secret://infra/db_pass.v1-prod@localhost:5432/app";
        let refs = collect_infra_references(template).unwrap();
        assert_eq!(
            refs,
            vec!["db_user".to_string(), "db_pass.v1-prod".to_string()]
        );

        let resolved = resolve_infra_string(&store, template).unwrap();
        assert_eq!(
            resolved.as_str(),
            "postgres://alice:s3cr3t@localhost:5432/app"
        );
    }

    #[test]
    fn resolves_infra_map_and_propagates_errors() {
        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "api_key",
                Zeroizing::new("key_123".into()),
            )
            .unwrap();

        let mut map = BTreeMap::new();
        map.insert("AUTH".into(), "Bearer secret://infra/api_key".into());
        map.insert("MODE".into(), "production".into());

        let resolved = resolve_infra_map(&store, &map).unwrap();
        assert_eq!(resolved.get("AUTH").unwrap().as_str(), "Bearer key_123");
        assert_eq!(resolved.get("MODE").unwrap().as_str(), "production");

        map.insert("LEAK".into(), "secret://user/card".into());
        assert!(matches!(
            resolve_infra_map(&store, &map),
            Err(VaultError::ForbiddenReference(_))
        ));
    }
}
