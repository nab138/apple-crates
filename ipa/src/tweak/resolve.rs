use super::binary::Architectures;
use super::*;
use macho::DependencyKind;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Note,
    Warning,
    /// Signing is refused.
    Blocking,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub level: Level,
    pub message: String,
}

impl Problem {
    fn new(level: Level, message: impl Into<String>) -> Self {
        Problem {
            level,
            message: message.into(),
        }
    }
}

/// What injecting a set of tweaks into an app involves, worked out before anything is written.
pub struct Injection {
    /// For each tweak, in order.
    pub problems: Vec<Vec<Problem>>,
    /// Install names to rewrite in the tweaks' binaries.
    pub(super) rewrites: BTreeMap<String, String>,
    /// Files not written, by tweak index: copies of the Substrate API the app or another tweak provides.
    pub(super) skipped: BTreeSet<(usize, PathBuf)>,
}

impl Injection {
    pub fn blocking(&self) -> Option<&Problem> {
        self.problems
            .iter()
            .flatten()
            .find(|problem| problem.level == Level::Blocking)
    }
}

/// Resolve every tweak's dependencies against iOS, the app and each other.
pub fn resolve(app: &App, tweaks: &[Tweak]) -> Injection {
    let mut problems: Vec<Vec<Problem>> = tweaks
        .iter()
        .map(|tweak| {
            let mut problems: Vec<Problem> = tweak
                .left_out
                .iter()
                .map(|note| Problem::new(Level::Note, format!("Left out: {note}")))
                .collect();
            match (tweak.files.is_empty(), tweak.injected().next()) {
                (true, _) => problems.push(Problem::new(
                    Level::Warning,
                    "Nothing in it can go in an app: it may be a jailbreak app or tool rather than a tweak",
                )),
                (false, None) => problems.push(Problem::new(
                    Level::Note,
                    "Nothing in it is loaded at launch; it only provides libraries to other tweaks",
                )),
                (false, Some(_)) => {}
            }
            problems
        })
        .collect();

    // One copy of the Substrate API is enough: the app's own, else the first tweak's.
    let app_substrate = SUBSTRATE_PROVIDERS.iter().find_map(|name| {
        let bundled = match *name {
            "CydiaSubstrate" => "CydiaSubstrate.framework",
            name => name,
        };
        app.frameworks
            .iter()
            .any(|existing| existing == bundled)
            .then(|| match *name {
                "CydiaSubstrate" => String::from(SUBSTRATE_INSTALL_NAME),
                name => format!("@rpath/{name}"),
            })
    });
    let substrate_tweak = match app_substrate {
        Some(_) => None,
        None => tweaks
            .iter()
            .position(|tweak| tweak.files.iter().any(TweakFile::is_substrate)),
    };
    let mut skipped: BTreeSet<(usize, PathBuf)> = BTreeSet::new();
    for (index, tweak) in tweaks.iter().enumerate() {
        if Some(index) == substrate_tweak {
            continue;
        }
        let copies: Vec<&TweakFile> = tweak
            .files
            .iter()
            .filter(|file| file.is_substrate())
            .collect();
        if !copies.is_empty() {
            let used = match (&app_substrate, substrate_tweak) {
                (Some(_), _) => String::from("the app's own"),
                (None, Some(other)) => format!("{}'s", tweaks[other].name),
                (None, None) => String::from("another"),
            };
            problems[index].push(Problem::new(
                Level::Note,
                format!("Its copy of the Substrate API is left out: {used} is used"),
            ));
            skipped.extend(copies.iter().map(|file| (index, file.destination.clone())));
        }
    }

    // Two files in one place, or a file the app already has, can't both be kept.
    let mut destinations: BTreeMap<&Path, usize> = BTreeMap::new();
    for (index, tweak) in tweaks.iter().enumerate() {
        for file in tweak
            .files
            .iter()
            .filter(|file| !skipped.contains(&(index, file.destination.clone())))
        {
            let top = file
                .destination
                .iter()
                .next()
                .and_then(|part| part.to_str());
            let replaced = app
                .included_tweaks
                .iter()
                .find(|included| file.destination == Path::new(&included.file));
            if let Some(included) = replaced {
                problems[index].push(Problem::new(
                    Level::Note,
                    format!("Replaces the {} already in the app", included.file),
                ));
            } else if top.is_some_and(|top| app.frameworks.iter().any(|existing| existing == top)) {
                problems[index].push(Problem::new(
                    Level::Blocking,
                    format!("The app already has Frameworks/{}", top.unwrap_or_default()),
                ));
            } else if let Some(other) = destinations.insert(&file.destination, index)
                && other != index
            {
                let message = format!(
                    "{} and {} both put Frameworks/{} in the app",
                    tweaks[other].name,
                    tweak.name,
                    file.destination.display()
                );
                problems[other].push(Problem::new(Level::Blocking, message.clone()));
                problems[index].push(Problem::new(Level::Blocking, message));
            }
        }
    }

    // Binaries by file name, for dependencies that name them by their old location.
    let providers: BTreeMap<&str, (usize, &TweakFile)> = tweaks
        .iter()
        .enumerate()
        .flat_map(|(index, tweak)| {
            let skipped = &skipped;
            tweak
                .files
                .iter()
                .filter(move |file| {
                    file.binary.is_some() && !skipped.contains(&(index, file.destination.clone()))
                })
                .map(move |file| (file.name(), (index, file)))
        })
        .collect();
    let substrate = app_substrate.or_else(|| {
        SUBSTRATE_PROVIDERS
            .iter()
            .find_map(|name| providers.get(name))
            .map(|(_, file)| file.install_name())
    });

    let mut rewrites = BTreeMap::new();
    let mut visited: BTreeSet<(usize, &Path)> = BTreeSet::new();
    let mut pending: Vec<(usize, &TweakFile)> = tweaks
        .iter()
        .enumerate()
        .flat_map(|(index, tweak)| tweak.injected().map(move |file| (index, file)))
        .filter(|(index, file)| !skipped.contains(&(*index, file.destination.clone())))
        .collect();
    // Only what is loaded matters: a package's spare copies may link anything.
    while let Some((index, file)) = pending.pop() {
        if !visited.insert((index, &file.destination)) {
            continue;
        }
        let binary = match &file.binary {
            Some(binary) => binary,
            None => {
                problems[index].push(Problem::new(
                    Level::Blocking,
                    format!("{} is not a library that can be read", file.name()),
                ));
                continue;
            }
        };
        match binary.architectures {
            Architectures::Loadable => {}
            Architectures::Arm64eOnly => problems[index].push(Problem::new(
                Level::Blocking,
                format!(
                    "{} is built for arm64e only, which apps can't load",
                    file.name()
                ),
            )),
            Architectures::NoArm64 => problems[index].push(Problem::new(
                Level::Blocking,
                format!("{} has no arm64 code", file.name()),
            )),
        }
        if let Some(filter) = &file.filter
            && let Some(message) = filter_problem(filter, app)
        {
            problems[index].push(Problem::new(Level::Warning, message));
        }

        for dependency in &binary.dependencies {
            let name = dependency.path.rsplit('/').next().unwrap_or_default();
            let is_weak = dependency.kind == DependencyKind::Weak;
            if SUBSTRATE_NAMES.contains(&name) {
                let target = substrate.clone().unwrap_or_else(|| {
                    if !is_weak {
                        problems[index].push(Problem::new(
                            Level::Warning,
                            "It needs the Substrate API, which nothing added here provides: add ElleKit as a tweak too, or the app will crash at launch",
                        ));
                    }
                    String::from(SUBSTRATE_INSTALL_NAME)
                });
                if let Some((provider_index, provider)) = substrate_provider(&providers) {
                    pending.push((provider_index, provider));
                }
                rewrites.insert(dependency.path.clone(), target);
            } else if let Some((provider_index, provider)) = providers.get(name) {
                rewrites.insert(dependency.path.clone(), provider.install_name());
                pending.push((*provider_index, provider));
            } else if !is_system(&dependency.path)
                && !is_in_system_rpath(&dependency.path, &binary.rpaths)
                && !is_in_app(&dependency.path, app)
                && !is_weak
            {
                problems[index].push(Problem::new(
                    Level::Warning,
                    format!(
                        "{} needs {}, which neither iOS, the app nor the added tweaks provide",
                        file.name(),
                        dependency.path
                    ),
                ));
            }
        }
    }
    for problems in &mut problems {
        let mut seen = BTreeSet::new();
        problems.retain(|problem| seen.insert(problem.message.clone()));
        problems.sort_by_key(|problem| std::cmp::Reverse(problem.level));
    }
    Injection {
        problems,
        rewrites,
        skipped,
    }
}

fn substrate_provider<'t>(
    providers: &BTreeMap<&str, (usize, &'t TweakFile)>,
) -> Option<(usize, &'t TweakFile)> {
    SUBSTRATE_PROVIDERS
        .iter()
        .find_map(|name| providers.get(name))
        .copied()
}

fn is_system(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    path.starts_with("/System/")
        || path.starts_with("/usr/lib/system/")
        || path.starts_with("/usr/lib/swift/")
        || (path.starts_with("/usr/lib/")
            && SYSTEM_LIBRARY_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix)))
}

/// Whether an `@rpath` dependency is found in iOS through one of the binary's own rpaths, as Swift
/// libraries are through `/usr/lib/swift`.
fn is_in_system_rpath(path: &str, rpaths: &[String]) -> bool {
    path.strip_prefix("@rpath/").is_some_and(|relative| {
        rpaths
            .iter()
            .filter(|rpath| rpath.starts_with('/'))
            .any(|rpath| is_system(&format!("{}/{relative}", rpath.trim_end_matches('/'))))
    })
}

/// Whether a relative dependency names something in the app's own Frameworks folder.
fn is_in_app(path: &str, app: &App) -> bool {
    let relative = ["@rpath/", "@executable_path/Frameworks/", "@loader_path/"]
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix));
    relative
        .and_then(|relative| relative.split('/').next())
        .is_some_and(|top| app.frameworks.iter().any(|existing| existing == top))
}

fn filter_problem(filter: &Filter, app: &App) -> Option<String> {
    let named = filter.bundles.iter().any(|bundle| {
        *bundle == app.metadata.bundle_id || UNIVERSAL_FILTERS.contains(&bundle.as_str())
    }) || filter.executables.contains(&app.metadata.executable);
    let targets: Vec<&str> = filter
        .bundles
        .iter()
        .chain(&filter.executables)
        .map(String::as_str)
        .collect();
    (!named && !targets.is_empty()).then(|| {
        format!(
            "Its filter is for {}, not this app, so it may do nothing here",
            targets.join(", ")
        )
    })
}
