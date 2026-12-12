use crate::{App, Entitlements, EntitlementsSource, Error, Overrides, parse_plist};
use plist::{Dictionary, Value};

pub fn effective(
    app: &App,
    overrides: &Overrides,
    team: Option<&str>,
) -> Result<Dictionary, Error> {
    let values = match &overrides.entitlements_xml {
        Some(xml) => parse_plist(xml.as_bytes(), "edited entitlements")?,
        None => app
            .entitlements
            .as_ref()
            .map(|e| e.values.clone())
            .unwrap_or_default(),
    };
    Ok(match team {
        Some(team) => Entitlements {
            source: EntitlementsSource::Executable,
            values,
        }
        .for_team(team),
        None => values,
    })
}

pub fn xml(values: Dictionary) -> Result<String, Error> {
    let mut bytes = Vec::new();
    Value::Dictionary(values)
        .to_writer_xml(&mut bytes)
        .map_err(|source| Error::Plist {
            label: "edited entitlements".into(),
            source,
        })?;
    Ok(String::from_utf8(bytes).expect("plist XML is UTF-8"))
}

/// Whether a profile grant permits a requested value, including wildcard identifiers.
pub fn permits(granted: &Value, requested: &Value) -> bool {
    match (granted, requested) {
        (Value::String(grant), Value::String(wanted)) => {
            grant == wanted
                || grant
                    .strip_suffix('*')
                    .is_some_and(|prefix| wanted.starts_with(prefix))
        }
        (Value::Array(grants), Value::Array(wanted)) => wanted
            .iter()
            .all(|value| grants.iter().any(|grant| permits(grant, value))),
        (Value::Dictionary(grants), Value::Dictionary(wanted)) => wanted
            .iter()
            .all(|(key, value)| grants.get(key).is_some_and(|grant| permits(grant, value))),
        _ => granted == requested,
    }
}

pub fn groups(values: &Dictionary) -> Vec<String> {
    values
        .get("com.apple.security.application-groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_string)
        .map(str::to_string)
        .collect()
}

/// Adjust unchanged identity defaults to the bundle chosen by signing's existing plan.
pub fn for_signing(
    app: &App,
    overrides: &Overrides,
    team: &str,
    bundle_id: &str,
    app_groups: &[String],
) -> Result<Dictionary, Error> {
    let mut values = effective(app, overrides, Some(team))?;
    let defaults = effective(app, &Overrides::default(), Some(team))?;
    if values.get("application-identifier") == defaults.get("application-identifier")
        && values.contains_key("application-identifier")
    {
        let identifier = if bundle_id.starts_with(&format!("{team}.")) {
            bundle_id.to_string()
        } else {
            format!("{team}.{bundle_id}")
        };
        values.insert("application-identifier".into(), Value::from(identifier));
    }
    if values.get("keychain-access-groups") == defaults.get("keychain-access-groups")
        && let Some(Value::Array(groups)) = values.get_mut("keychain-access-groups")
    {
        for group in groups {
            if let Value::String(group) = group {
                *group = group.replace(&app.metadata.bundle_id, bundle_id);
            }
        }
    }
    if values
        .get("com.apple.security.application-groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| groups.iter().all(|group| group.as_string().is_some()))
    {
        values.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(
                app_groups
                    .iter()
                    .map(|id| Value::from(id.clone()))
                    .collect(),
            ),
        );
    }
    Ok(values)
}

pub fn missing_grants(granted: &Dictionary, wanted: &Dictionary) -> Vec<String> {
    wanted
        .iter()
        .filter(|(key, value)| {
            !granted
                .get(key.as_str())
                .is_some_and(|grant| permits(grant, value))
                && !matches!(value, Value::Boolean(false))
                && !matches!(value, Value::Array(values) if values.is_empty())
        })
        .map(|(key, _)| key.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Metadata;

    fn app() -> App {
        App {
            info: Dictionary::new(),
            path: "App.ipa".into(),
            size: 0,
            icon: None,
            frameworks: Vec::new(),
            included_tweaks: Vec::new(),
            nested_bundles: Vec::new(),
            metadata: Metadata {
                name: "App".into(),
                bundle_id: "com.example.app".into(),
                version: "1".into(),
                build: "1".into(),
                executable: "App".into(),
                minimum_os: "16".into(),
                device_families: Vec::new(),
            },
            entitlements: Some(Entitlements {
                source: EntitlementsSource::Executable,
                values: Dictionary::from_iter([
                    ("com.apple.developer.team-identifier", Value::from("OLD")),
                    ("application-identifier", Value::from("OLD.com.example.app")),
                    (
                        "keychain-access-groups",
                        Value::Array(vec![Value::from("OLD.com.example.app")]),
                    ),
                ]),
            }),
        }
    }

    #[test]
    fn malformed_snapshots_are_rejected() {
        let overrides = Overrides {
            entitlements_xml: Some("not a plist".into()),
            ..Overrides::default()
        };
        assert!(effective(&app(), &overrides, Some("TEAM")).is_err());
    }

    #[test]
    fn snapshots_persist_losslessly_and_keep_removals() {
        let values = Dictionary::from_iter([(
            "a",
            Value::Array(vec![Value::Boolean(true), Value::Integer(5.into())]),
        )]);
        let overrides = Overrides {
            entitlements_xml: Some(xml(values.clone()).unwrap()),
            ..Overrides::default()
        };
        let stored = toml::to_string(&overrides).unwrap();
        let restored: Overrides = toml::from_str(&stored).unwrap();
        assert_eq!(effective(&app(), &restored, Some("TEAM")).unwrap(), values);
    }

    #[test]
    fn unchanged_identity_defaults_follow_the_signing_plan() {
        let app = app();
        let mut values = effective(&app, &Overrides::default(), Some("TEAM")).unwrap();
        values.insert("get-task-allow".into(), Value::Boolean(true));
        let overrides = Overrides {
            entitlements_xml: Some(xml(values).unwrap()),
            ..Overrides::default()
        };
        let values = for_signing(&app, &overrides, "TEAM", "com.example.app.TEAM", &[]).unwrap();
        assert_eq!(
            values["application-identifier"],
            Value::from("TEAM.com.example.app.TEAM")
        );
        assert_eq!(
            values["keychain-access-groups"],
            Value::Array(vec![Value::from("TEAM.com.example.app.TEAM")])
        );
    }

    #[test]
    fn profile_validation_accepts_subsets_and_reports_only_missing_keys() {
        let grants = Dictionary::from_iter([
            (
                "keychain-access-groups",
                Value::Array(vec![Value::from("TEAM.*")]),
            ),
            ("get-task-allow", Value::Boolean(true)),
        ]);
        let wanted = Dictionary::from_iter([
            (
                "keychain-access-groups",
                Value::Array(vec![Value::from("TEAM.example")]),
            ),
            ("get-task-allow", Value::Boolean(false)),
            ("com.apple.developer.healthkit", Value::Boolean(true)),
            ("empty", Value::Array(vec![])),
        ]);
        assert_eq!(
            missing_grants(&grants, &wanted),
            ["com.apple.developer.healthkit"]
        );
        assert!(!permits(&Value::from("TEAM.*"), &Value::from("OTHER.app")));
    }
}
