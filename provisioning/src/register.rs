use crate::plan::{Plan, Target};
use crate::team::{AppGroup, Team};
use crate::{Error, portal, profile_app_groups};
use std::collections::BTreeMap;
use xcode::{AppIdFeature, XcodeSession};

/// What `register` is doing, for progress reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration<'p> {
    CreatingAppID(&'p str),
    CreatingAppGroup(&'p str),
    AssigningAppGroups(&'p str),
}

/// Create the missing App IDs and app groups, and give each App ID its groups. Return the
/// refreshed team.
pub async fn register(
    xcode: &XcodeSession<'_>,
    team: Team,
    plan: &Plan,
    mut progress: impl FnMut(Registration<'_>),
) -> Result<Team, Error> {
    let missing = plan.missing();
    let grouped: Vec<&Target> = plan
        .targets()
        .filter(|target| !target.app_groups.is_empty())
        .collect();
    if missing.is_empty() && grouped.is_empty() {
        return Ok(team);
    }

    for target in missing {
        progress(Registration::CreatingAppID(&target.identifier));
        portal::add_app_id(xcode, &team.id, &target.identifier, &target.name).await?;
    }
    // The portal answers with the new group, so only new App IDs need a fresh listing.
    let mut groups: BTreeMap<String, AppGroup> = team
        .app_groups
        .iter()
        .flatten()
        .map(|group| (group.identifier.clone(), group.clone()))
        .collect();
    for group in plan.missing_app_groups() {
        progress(Registration::CreatingAppGroup(&group.identifier));
        let created =
            portal::add_app_group(xcode, &team.id, &group.identifier, &group.identifier).await?;
        groups.insert(created.identifier.clone(), created);
    }
    let team = portal::refresh_team(xcode, &team).await?;

    for target in grouped {
        progress(Registration::AssigningAppGroups(&target.identifier));
        let app_id = team
            .app_id(&target.identifier)
            .ok_or_else(|| Error::AppIDPending(target.identifier.clone()))?;
        let assigned = target
            .app_groups
            .iter()
            .map(|identifier| {
                groups
                    .get(identifier)
                    .ok_or_else(|| Error::AppGroupPending(identifier.clone()))
            })
            .collect::<Result<Vec<&AppGroup>, Error>>()?;
        if !app_id.has_capability(AppIdFeature::AppGroup) {
            portal::enable_app_groups(xcode, &team.id, app_id).await?;
        }
        portal::assign_app_groups(xcode, &team.id, app_id, &assigned).await?;
    }
    portal::refresh_team(xcode, &team).await
}

/// Make sure the profile carries the groups just assigned, or signing would drop them.
pub fn check_app_groups(target: &Target, profile: &[u8]) -> Result<(), Error> {
    let granted = profile_app_groups(profile);
    let missing: Vec<String> = target
        .app_groups
        .iter()
        .filter(|group| !granted.contains(group))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Error::ProfileAppGroups {
            bundle_id: target.bundle_id.clone(),
            groups: missing,
        })
    }
}
