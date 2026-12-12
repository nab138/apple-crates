use crate::team::{AppGroup, AppID, Team};
use ipa::{App, NestedBundle, Overrides};
use std::collections::BTreeSet;
use thiserror::Error;

// Like Xcode for free accounts, new App IDs and app groups append the team ID to the
// identifier. Existing ones following either the suffixed or the prefixed layout are
// reused, preferring the layout that needs fewer new App IDs.

#[derive(Debug, Error, PartialEq)]
pub enum Error {
    #[error("Cannot read the edited entitlements: {0}")]
    Entitlements(String),
    #[error("The App ID {app_id} does not match the bundle identifier {bundle_id}")]
    Mismatch { app_id: String, bundle_id: String },
    #[error("Signing needs {needed} new App ID{}, but Apple allows only {available} more for {team}", if *needed == 1 { "" } else { "s" })]
    Quota {
        needed: usize,
        available: u64,
        team: String,
    },
    #[error("{app} uses app groups, but Apple would not list the app groups of {team}")]
    AppGroupsUnavailable { app: String, team: String },
    #[error("{bundle} uses app groups, which the wildcard App ID {app_id} cannot have")]
    WildcardAppGroups { bundle: String, app_id: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// The bundle identifier inside the IPA.
    pub source: String,
    /// The App ID's identifier, which may be a wildcard.
    pub identifier: String,
    /// The bundle identifier after signing.
    pub bundle_id: String,
    pub name: String,
    pub exists: bool,
    /// The identifiers of the team's app groups the bundle uses.
    pub app_groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GroupTarget {
    /// The group identifier the app was built with.
    pub source: String,
    pub identifier: String,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub root: Target,
    pub nested: Vec<Target>,
    pub app_groups: Vec<GroupTarget>,
}

impl Plan {
    pub fn targets(&self) -> impl Iterator<Item = &Target> {
        std::iter::once(&self.root).chain(&self.nested)
    }

    /// The App IDs to create, once each.
    pub fn missing(&self) -> Vec<&Target> {
        let mut missing: Vec<&Target> = Vec::new();
        for target in self.targets().filter(|target| !target.exists) {
            if !missing
                .iter()
                .any(|known| known.identifier == target.identifier)
            {
                missing.push(target);
            }
        }
        missing
    }

    pub fn missing_app_groups(&self) -> Vec<&GroupTarget> {
        self.app_groups
            .iter()
            .filter(|group| !group.exists)
            .collect()
    }
}

/// Plan signing `app` with `manual`, or with matching App IDs when it is `None`.
pub fn plan(
    team: &Team,
    manual: Option<&AppID>,
    app: &App,
    overrides: &Overrides,
) -> Result<Plan, Error> {
    let metadata = app.metadata(overrides);
    let bundle = Bundle {
        name: &metadata.name,
        bundle_id: metadata.bundle_id.trim(),
        original_bundle_id: &app.metadata.bundle_id,
        nested: app.signed_bundles(overrides).collect(),
    };
    let plan = match manual {
        Some(app_id) => manual_plan(&team.id, &team.app_ids, app_id, &bundle)?,
        None => automatic_plan(&team.id, &team.app_ids, &bundle),
    };
    let groups = if overrides.entitlements_xml.is_some() {
        let values = ipa::entitlements::effective(app, overrides, Some(&team.id))
            .map_err(|error| Error::Entitlements(error.to_string()))?;
        ipa::entitlements::groups(&values)
    } else {
        app.app_groups()
    };
    let plan = with_app_groups(plan, team, groups, &bundle)?;

    let needed = plan.missing().len();
    match team.available_app_ids {
        Some(available) if needed as u64 > available => Err(Error::Quota {
            needed,
            available,
            team: team.name.clone(),
        }),
        _ => Ok(plan),
    }
}

/// Append the team ID to `identifier`, unless it already has it.
pub fn team_bundle_id(identifier: &str, team_id: &str) -> String {
    let team_id = team_id.trim();
    let has_team = identifier
        .strip_prefix(team_id)
        .is_some_and(|rest| rest.starts_with('.'))
        || identifier
            .strip_suffix(team_id)
            .is_some_and(|rest| rest.ends_with('.'));
    if team_id.is_empty() || has_team {
        identifier.to_string()
    } else {
        format!("{identifier}.{team_id}")
    }
}

/// Whether an App ID, possibly a wildcard, covers `identifier`.
pub fn matches(app_id: &str, identifier: &str) -> bool {
    app_id == identifier
        || app_id
            .strip_suffix('*')
            .is_some_and(|prefix| identifier.starts_with(prefix))
}

struct Bundle<'a> {
    name: &'a str,
    bundle_id: &'a str,
    original_bundle_id: &'a str,
    nested: Vec<&'a NestedBundle>,
}

fn manual_plan(
    team_id: &str,
    app_ids: &[AppID],
    selected: &AppID,
    bundle: &Bundle,
) -> Result<Plan, Error> {
    let fallback = team_bundle_id(bundle.bundle_id, team_id);
    let matches = matches(&selected.identifier, bundle.bundle_id)
        || matches(&selected.identifier, &fallback)
        || (!selected.is_wildcard()
            && without_team(&selected.identifier, team_id)
                == without_team(bundle.bundle_id, team_id));
    if matches {
        let bundle_id = if selected.is_wildcard() {
            fallback
        } else {
            selected.identifier.clone()
        };
        Ok(Plan {
            nested: nested_targets(team_id, app_ids, bundle, &bundle_id),
            root: Target {
                source: bundle.bundle_id.to_string(),
                identifier: selected.identifier.clone(),
                bundle_id,
                name: bundle.name.to_string(),
                exists: true,
                app_groups: Vec::new(),
            },
            app_groups: Vec::new(),
        })
    } else {
        Err(Error::Mismatch {
            app_id: selected.identifier.clone(),
            bundle_id: bundle.bundle_id.to_string(),
        })
    }
}

fn automatic_plan(team_id: &str, app_ids: &[AppID], bundle: &Bundle) -> Plan {
    let fallback = team_bundle_id(bundle.bundle_id, team_id);
    let canonical = without_team(bundle.bundle_id, team_id);
    let root = |identifier: &str, exists| Target {
        source: bundle.bundle_id.to_string(),
        identifier: identifier.to_string(),
        bundle_id: identifier.to_string(),
        name: bundle.name.to_string(),
        exists,
        app_groups: Vec::new(),
    };
    let mut candidates: Vec<Target> = app_ids
        .iter()
        .filter(|app_id| {
            !app_id.is_wildcard() && without_team(&app_id.identifier, team_id) == canonical
        })
        .map(|app_id| root(&app_id.identifier, true))
        .collect();
    if !candidates
        .iter()
        .any(|target| target.identifier == fallback)
    {
        candidates.push(root(&fallback, false));
    }

    candidates
        .into_iter()
        .map(|root| {
            let nested = nested_targets(team_id, app_ids, bundle, &root.bundle_id);
            let missing =
                usize::from(!root.exists) + nested.iter().filter(|target| !target.exists).count();
            let preference = match (root.exists, root.bundle_id.as_str()) {
                (true, id) if id == bundle.bundle_id => 0,
                (true, id) if id == fallback => 1,
                (true, _) => 2,
                (false, _) => 3,
            };
            (
                (missing, preference),
                Plan {
                    root,
                    nested,
                    app_groups: Vec::new(),
                },
            )
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, plan)| plan)
        .expect("The team-suffixed identifier is always a candidate.")
}

fn nested_targets(
    team_id: &str,
    app_ids: &[AppID],
    bundle: &Bundle,
    root_bundle_id: &str,
) -> Vec<Target> {
    let root_prefix = format!("{root_bundle_id}.");
    bundle
        .nested
        .iter()
        .map(|nested| {
            let desired = rebased_nested_id(bundle, root_bundle_id, &nested.bundle_id, team_id);
            let canonical = without_team(&desired, team_id);
            let existing = app_ids
                .iter()
                .find(|app_id| app_id.identifier == desired)
                .or_else(|| {
                    app_ids.iter().find(|app_id| {
                        !app_id.is_wildcard()
                            && app_id.identifier.starts_with(&root_prefix)
                            && without_team(&app_id.identifier, team_id) == canonical
                    })
                });
            let identifier = existing.map_or(desired, |app_id| app_id.identifier.clone());
            Target {
                source: nested.bundle_id.clone(),
                identifier: identifier.clone(),
                bundle_id: identifier,
                name: nested.name.clone(),
                exists: existing.is_some(),
                app_groups: Vec::new(),
            }
        })
        .collect()
}

/// Move a nested identifier under the signed root identifier.
fn rebased_nested_id(bundle: &Bundle, root_bundle_id: &str, nested: &str, team_id: &str) -> String {
    let suffix = |root: &str, nested: &str| {
        nested
            .strip_prefix(root)
            .filter(|suffix| suffix.starts_with('.'))
            .map(str::to_string)
    };
    let nested_canonical = without_team(nested, team_id);
    suffix(
        &without_team(bundle.original_bundle_id, team_id),
        &nested_canonical,
    )
    .or_else(|| suffix(&without_team(bundle.bundle_id, team_id), &nested_canonical))
    .map(|suffix| format!("{root_bundle_id}{suffix}"))
    .unwrap_or_else(|| match suffix(bundle.original_bundle_id, nested) {
        Some(suffix) => format!("{}{suffix}", team_bundle_id(bundle.bundle_id, team_id)),
        None => team_bundle_id(nested, team_id),
    })
}

/// Give each target the team's counterparts of the app groups it was built with.
fn with_app_groups(
    mut plan: Plan,
    team: &Team,
    root_groups: Vec<String>,
    bundle: &Bundle,
) -> Result<Plan, Error> {
    let sources: Vec<(usize, &[String])> = std::iter::once(root_groups.as_slice())
        .chain(
            bundle
                .nested
                .iter()
                .map(|nested| nested.app_groups.as_slice()),
        )
        .enumerate()
        .filter(|(_, groups)| !groups.is_empty())
        .collect();
    if sources.is_empty() {
        return Ok(plan);
    }
    let existing = match &team.app_groups {
        Some(existing) => existing,
        None => {
            return Err(Error::AppGroupsUnavailable {
                app: bundle.name.to_string(),
                team: team.name.clone(),
            });
        }
    };

    let mut seen = BTreeSet::new();
    for (index, groups) in sources {
        let target = match index {
            0 => &mut plan.root,
            index => &mut plan.nested[index - 1],
        };
        // Wildcard App IDs cannot have capabilities.
        if target.identifier.contains('*') {
            return Err(Error::WildcardAppGroups {
                bundle: target.name.clone(),
                app_id: target.identifier.clone(),
            });
        }
        for source in groups {
            let group = group_target(source, &team.id, existing);
            target.app_groups.push(group.identifier.clone());
            if seen.insert(group.identifier.clone()) {
                plan.app_groups.push(group);
            }
        }
    }
    Ok(plan)
}

fn group_target(source: &str, team_id: &str, existing: &[AppGroup]) -> GroupTarget {
    let desired = team_bundle_id(source, team_id);
    let canonical = without_team(source, team_id);
    let found = existing
        .iter()
        .find(|group| group.identifier == source)
        .or_else(|| existing.iter().find(|group| group.identifier == desired))
        .or_else(|| {
            existing
                .iter()
                .find(|group| without_team(&group.identifier, team_id) == canonical)
        });
    GroupTarget {
        source: source.to_string(),
        identifier: found.map_or(desired, |group| group.identifier.clone()),
        exists: found.is_some(),
    }
}

fn without_team(identifier: &str, team_id: &str) -> String {
    let team_id = team_id.trim();
    if team_id.is_empty() {
        identifier.trim().to_string()
    } else {
        identifier
            .trim()
            .split('.')
            .filter(|component| *component != team_id)
            .collect::<Vec<_>>()
            .join(".")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipa::{BundleKind, DeviceFamily, Entitlements, EntitlementsSource, Field, Metadata};
    use plist::{Dictionary, Value};

    fn app_id(identifier: &str) -> AppID {
        AppID {
            id: format!("portal-{identifier}"),
            identifier: identifier.to_string(),
            name: identifier.to_string(),
            features: Dictionary::new(),
            expiration: None,
        }
    }

    fn app_group(identifier: &str) -> AppGroup {
        AppGroup {
            id: format!("portal-{identifier}"),
            identifier: identifier.to_string(),
            name: identifier.to_string(),
        }
    }

    fn nested(bundle_id: &str, app_groups: &[&str]) -> NestedBundle {
        NestedBundle {
            path: format!("PlugIns/{bundle_id}.appex").into(),
            name: bundle_id.rsplit('.').next().unwrap().to_string(),
            bundle_id: bundle_id.to_string(),
            kind: BundleKind::Extension,
            app_groups: app_groups.iter().map(ToString::to_string).collect(),
        }
    }

    fn app(bundle_id: &str, nested_ids: &[&str]) -> App {
        App {
            info: Dictionary::new(),
            path: "/tmp/Example.ipa".into(),
            size: 0,
            metadata: Metadata {
                name: "Example".to_string(),
                bundle_id: bundle_id.to_string(),
                version: "1.0".to_string(),
                build: "1".to_string(),
                executable: "Example".to_string(),
                minimum_os: "15.0".to_string(),
                device_families: vec![DeviceFamily::IPhone],
            },
            frameworks: Vec::new(),
            included_tweaks: Vec::new(),
            nested_bundles: nested_ids
                .iter()
                .map(|bundle_id| nested(bundle_id, &[]))
                .collect(),
            icon: None,
            entitlements: None,
        }
    }

    fn with_root_groups(mut app: App, groups: &[&str]) -> App {
        let mut values = Dictionary::new();
        values.insert(
            "com.apple.security.application-groups".to_string(),
            Value::Array(groups.iter().map(|group| Value::from(*group)).collect()),
        );
        app.entitlements = Some(Entitlements {
            source: EntitlementsSource::Executable,
            values,
        });
        app
    }

    fn team(app_ids: Vec<AppID>, available: Option<u64>) -> Team {
        Team {
            id: "TEAM".to_string(),
            name: "Example Team".to_string(),
            kind: "Individual".to_string(),
            app_ids,
            available_app_ids: available,
            max_app_ids: Some(10),
            app_groups: Some(Vec::new()),
            certificates: Vec::new(),
            fetched: std::time::SystemTime::now(),
        }
    }

    fn missing(plan: &Plan) -> Vec<&str> {
        plan.missing()
            .iter()
            .map(|target| target.identifier.as_str())
            .collect()
    }

    fn overridden(bundle_id: &str, app: &App) -> Overrides {
        let mut overrides = Overrides::default();
        overrides.set(Field::BundleID, bundle_id.to_string(), &app.metadata);
        overrides
    }

    #[test]
    fn team_bundle_ids_follow_the_xcode_layout() {
        assert_eq!(
            team_bundle_id("com.example.app", "TEAM"),
            "com.example.app.TEAM"
        );
        assert_eq!(
            team_bundle_id("com.example.app.TEAM", "TEAM"),
            "com.example.app.TEAM"
        );
        assert_eq!(
            team_bundle_id("TEAM.com.example.app", "TEAM"),
            "TEAM.com.example.app"
        );
    }

    #[test]
    fn wildcard_app_ids_cover_their_prefix() {
        assert!(matches("TEAM.com.example.app", "TEAM.com.example.app"));
        assert!(matches("TEAM.com.example.*", "TEAM.com.example.app"));
        assert!(!matches("TEAM.com.other.app", "TEAM.com.example.app"));
    }

    #[test]
    fn missing_root_and_nested_app_ids_are_counted_once() {
        let app = app(
            "com.example.app",
            &[
                "com.example.app.widget",
                "com.example.app.widget",
                "com.example.app.share",
            ],
        );
        let team = team(vec![app_id("com.example.app.TEAM.widget")], Some(5));

        let plan = plan(&team, None, &app, &Overrides::default()).unwrap();

        assert_eq!(
            missing(&plan),
            ["com.example.app.TEAM", "com.example.app.TEAM.share"]
        );
    }

    #[test]
    fn stripped_extensions_need_no_app_ids() {
        let mut app = app(
            "com.example.app",
            &["com.example.app.widget", "com.example.app.watch"],
        );
        app.nested_bundles[1].kind = BundleKind::App;
        let overrides = Overrides {
            strip_extensions: true,
            ..Overrides::default()
        };

        let plan = plan(&team(Vec::new(), Some(5)), None, &app, &overrides).unwrap();

        assert_eq!(
            missing(&plan),
            ["com.example.app.TEAM", "com.example.app.TEAM.watch"]
        );
    }

    #[test]
    fn individually_removed_extensions_need_no_app_ids_or_groups() {
        let mut app = app(
            "com.example.app",
            &["com.example.app.widget", "com.example.app.share"],
        );
        app.nested_bundles[0].app_groups = vec!["group.widget".into()];
        let overrides = Overrides {
            removed_extensions: vec!["com.example.app.widget".into()],
            ..Overrides::default()
        };
        let plan = plan(&team(Vec::new(), Some(2)), None, &app, &overrides).unwrap();
        assert_eq!(
            missing(&plan),
            ["com.example.app.TEAM", "com.example.app.TEAM.share"]
        );
        assert_eq!(app.signed_bundles(&overrides).count(), 1);
    }

    #[test]
    fn registered_app_ids_are_reused() {
        let app = app("com.example.app", &["com.example.app.widget"]);
        let team = team(
            vec![app_id("com.example.app"), app_id("com.example.app.widget")],
            Some(5),
        );

        let plan = plan(&team, None, &app, &Overrides::default()).unwrap();

        assert!(plan.missing().is_empty());
        assert_eq!(plan.root.bundle_id, "com.example.app");
        assert_eq!(plan.nested[0].bundle_id, "com.example.app.widget");
    }

    #[test]
    fn team_prefixed_app_ids_are_reused() {
        let app = app("com.example.app", &["com.example.app.widget"]);
        let team = team(
            vec![
                app_id("TEAM.com.example.app"),
                app_id("TEAM.com.example.app.widget"),
            ],
            Some(5),
        );

        let plan = plan(&team, None, &app, &Overrides::default()).unwrap();

        assert!(plan.missing().is_empty());
        assert_eq!(plan.root.bundle_id, "TEAM.com.example.app");
        assert_eq!(plan.nested[0].bundle_id, "TEAM.com.example.app.widget");
    }

    #[test]
    fn the_layout_needing_fewer_new_app_ids_wins() {
        let app = app("com.example.app", &["com.example.app.widget"]);
        let team = team(
            vec![
                app_id("com.example.app.TEAM"),
                app_id("TEAM.com.example.app"),
                app_id("TEAM.com.example.app.widget"),
            ],
            Some(5),
        );

        let plan = plan(&team, None, &app, &Overrides::default()).unwrap();

        assert!(plan.missing().is_empty());
        assert_eq!(plan.root.bundle_id, "TEAM.com.example.app");
    }

    #[test]
    fn registered_app_ids_are_reused_after_a_bundle_id_override() {
        let app = app(
            "com.google.ios.youtube",
            &["com.google.ios.youtube.OpenYouTube.Extension"],
        );
        let overrides = overridden("ddcom.google.ios.youtube", &app);
        let team = team(
            vec![
                app_id("ddcom.google.ios.youtube.TEAM"),
                app_id("ddcom.google.ios.youtube.TEAM.OpenYouTube.Extension"),
            ],
            Some(5),
        );

        let plan = plan(&team, None, &app, &overrides).unwrap();

        assert!(plan.missing().is_empty());
    }

    #[test]
    fn nested_app_ids_move_under_an_overridden_root() {
        let app = app("com.example.app", &["com.example.app.SubApp.Extension"]);
        let overrides = overridden("altcom.example.app", &app);

        let plan = plan(&team(Vec::new(), Some(5)), None, &app, &overrides).unwrap();

        assert_eq!(
            missing(&plan),
            [
                "altcom.example.app.TEAM",
                "altcom.example.app.TEAM.SubApp.Extension"
            ]
        );
        assert_eq!(plan.nested[0].source, "com.example.app.SubApp.Extension");
    }

    #[test]
    fn edited_entitlements_replace_the_root_app_groups_in_the_plan() {
        let app = with_root_groups(app("com.example.app", &[]), &["group.original"]);
        let values = Dictionary::from_iter([(
            "com.apple.security.application-groups",
            Value::Array(vec![Value::from("group.edited")]),
        )]);
        let overrides = Overrides {
            entitlements_xml: Some(ipa::entitlements::xml(values).unwrap()),
            ..Overrides::default()
        };
        let plan = plan(&team(Vec::new(), Some(5)), None, &app, &overrides).unwrap();
        assert_eq!(plan.root.app_groups, ["group.edited.TEAM"]);
        assert_eq!(plan.app_groups.len(), 1);
        assert_eq!(plan.app_groups[0].source, "group.edited");
    }

    #[test]
    fn a_manual_app_id_is_used_but_not_created() {
        let app = app("com.example.app", &["com.example.app.widget"]);
        let selected = app_id("com.example.app.TEAM");
        let team = team(vec![selected.clone()], Some(4));

        let plan = plan(&team, Some(&selected), &app, &Overrides::default()).unwrap();

        assert_eq!(missing(&plan), ["com.example.app.TEAM.widget"]);
    }

    #[test]
    fn a_manual_wildcard_signs_the_team_suffixed_identifier() {
        let app = app("com.example.app", &[]);
        let selected = app_id("com.example.*");

        let plan = plan(
            &team(vec![selected.clone()], None),
            Some(&selected),
            &app,
            &Overrides::default(),
        )
        .unwrap();

        assert_eq!(plan.root.identifier, "com.example.*");
        assert_eq!(plan.root.bundle_id, "com.example.app.TEAM");
    }

    #[test]
    fn a_mismatched_manual_app_id_is_rejected() {
        let app = app("com.example.app", &[]);
        let selected = app_id("com.other.app.TEAM");

        let planned = plan(
            &team(Vec::new(), None),
            Some(&selected),
            &app,
            &Overrides::default(),
        );

        assert!(matches!(planned, Err(Error::Mismatch { .. })));
    }

    #[test]
    fn insufficient_quota_is_reported_before_signing() {
        let app = app("com.example.app", &["com.example.app.widget"]);

        assert_eq!(
            plan(
                &team(Vec::new(), Some(1)),
                None,
                &app,
                &Overrides::default()
            ),
            Err(Error::Quota {
                needed: 2,
                available: 1,
                team: "Example Team".to_string(),
            })
        );
    }

    #[test]
    fn shared_app_groups_are_created_once_with_the_team_suffix() {
        let mut app = with_root_groups(app("com.example.app", &[]), &["group.com.example.shared"]);
        app.nested_bundles = vec![nested(
            "com.example.app.widget",
            &["group.com.example.shared", "group.com.example.widget"],
        )];

        let plan = plan(&team(Vec::new(), None), None, &app, &Overrides::default()).unwrap();

        let created: Vec<&str> = plan
            .missing_app_groups()
            .iter()
            .map(|group| group.identifier.as_str())
            .collect();
        assert_eq!(
            created,
            [
                "group.com.example.shared.TEAM",
                "group.com.example.widget.TEAM"
            ]
        );
        assert_eq!(plan.root.app_groups, ["group.com.example.shared.TEAM"]);
        assert_eq!(plan.nested[0].app_groups.len(), 2);
    }

    #[test]
    fn existing_app_groups_are_reused() {
        let app = with_root_groups(
            app("com.example.app", &[]),
            &["group.com.example.mine", "group.com.example.other"],
        );
        let mut team = team(Vec::new(), None);
        team.app_groups = Some(vec![
            app_group("group.com.example.mine"),
            app_group("group.com.example.other.TEAM"),
        ]);

        let plan = plan(&team, None, &app, &Overrides::default()).unwrap();

        assert!(plan.missing_app_groups().is_empty());
        assert_eq!(
            plan.root.app_groups,
            ["group.com.example.mine", "group.com.example.other.TEAM"]
        );
    }

    #[test]
    fn a_wildcard_app_id_cannot_sign_an_app_using_app_groups() {
        let app = with_root_groups(app("com.example.app", &[]), &["group.com.example"]);
        let selected = app_id("com.example.*");

        let planned = plan(
            &team(vec![selected.clone()], None),
            Some(&selected),
            &app,
            &Overrides::default(),
        );

        assert!(matches!(planned, Err(Error::WildcardAppGroups { .. })));
    }

    #[test]
    fn unlisted_app_groups_only_block_apps_that_use_them() {
        let mut team = team(Vec::new(), None);
        team.app_groups = None;
        let plain = app("com.example.app", &[]);
        let grouped = with_root_groups(plain.clone(), &["group.com.example.shared"]);

        assert!(plan(&team, None, &plain, &Overrides::default()).is_ok());
        assert!(matches!(
            plan(&team, None, &grouped, &Overrides::default()),
            Err(Error::AppGroupsUnavailable { .. })
        ));
    }
}
