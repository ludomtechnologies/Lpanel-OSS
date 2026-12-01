use lpanel_proto::{ErrorCode, ResponseError};
use minijinja::{Environment, UndefinedBehavior, Value};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recipe {
    pub steps: Vec<Step>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ChecksumFormat {
    #[default]
    Text,
    GithubRelease,
    WordPressSha1,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Step {
    ComposerProject,
    Download {
        url: String,
        checksum_url: String,
        #[serde(default)]
        checksum_format: ChecksumFormat,
    },
    #[serde(rename = "wordpress_download")]
    WordPressDownload,
    #[serde(rename = "wordpress_litespeed")]
    WordPressLiteSpeed,
    Extract {
        #[serde(default)]
        strip_components: u8,
    },
    CreateDatabase,
    Run {
        argv: Vec<String>,
        stdin: Option<String>,
        when: Option<Condition>,
        #[serde(default = "default_timeout")]
        timeout_seconds: u64,
        #[serde(default = "default_memory")]
        memory_mb: u32,
    },
    WriteFile {
        path: String,
        contents: String,
        #[serde(default)]
        private: bool,
    },
    SetDocroot {
        path: String,
    },
    Cron {
        every_minutes: u32,
        argv: Vec<String>,
    },
    QueueWorker,
    Cleanup {
        path: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Condition {
    OpenLiteSpeed,
    LoadBalanced,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Cron {
    pub every_minutes: u32,
    pub argv: Vec<String>,
}

impl Step {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ComposerProject => "composer_project",
            Self::Download { .. } | Self::WordPressDownload => "download",
            Self::Extract { .. } => "extract",
            Self::CreateDatabase => "create_database",
            Self::Run { .. } | Self::WordPressLiteSpeed => "run",
            Self::WriteFile { .. } => "write_file",
            Self::SetDocroot { .. } => "set_docroot",
            Self::Cron { .. } => "cron",
            Self::QueueWorker => "queue_worker",
            Self::Cleanup { .. } => "cleanup",
        }
    }
}

impl Recipe {
    pub fn load(app: &str) -> Result<Self, ResponseError> {
        const CATALOG: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/app_recipes.rs"));
        let source = CATALOG
            .iter()
            .find_map(|&(name, source)| (name == app).then_some(source));
        Self::parse(source.ok_or_else(|| {
            ResponseError::new(ErrorCode::NotFound, "quick app recipe is unavailable")
        })?)
    }

    pub fn parse(source: &str) -> Result<Self, ResponseError> {
        let recipe: Self = toml::from_str(source).map_err(|_| invalid_recipe())?;
        if recipe.steps.is_empty() || recipe.steps.len() > 32 {
            return Err(invalid_recipe());
        }
        let mut archive = false;
        let mut db = false;
        let mut docroot = false;
        let mut crons = 0;
        let mut composer = false;
        let mut queue = false;
        for step in &recipe.steps {
            match step {
                Step::ComposerProject if !composer => composer = true,
                Step::Download { .. } | Step::WordPressDownload if !archive => archive = true,
                Step::Extract { strip_components } if archive && *strip_components <= 8 => {
                    archive = false;
                }
                Step::CreateDatabase if !db => db = true,
                Step::WordPressLiteSpeed => (),
                Step::SetDocroot { path } if !docroot && relative_path(path) => docroot = true,
                Step::Run {
                    argv,
                    timeout_seconds,
                    memory_mb,
                    ..
                } if command_template(argv)
                    && (1..=120).contains(timeout_seconds)
                    && (32..=1024).contains(memory_mb) => {}
                Step::Cron {
                    every_minutes,
                    argv,
                } if (1..=60).contains(every_minutes) && command_template(argv) && crons < 4 => {
                    crons += 1;
                }
                Step::QueueWorker if composer && !queue && crons < 4 => {
                    queue = true;
                    crons += 1;
                }
                Step::WriteFile { path, .. } | Step::Cleanup { path } if relative_path(path) => (),
                _ => return Err(invalid_recipe()),
            }
        }
        if archive {
            return Err(invalid_recipe());
        }
        Ok(recipe)
    }
}

pub(crate) fn relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 240
        && value.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && part.len() <= 64
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        })
}

fn default_timeout() -> u64 {
    60
}

fn default_memory() -> u32 {
    256
}

fn command_template(argv: &[String]) -> bool {
    let Some(program) = argv.first() else {
        return false;
    };
    let allowed = matches!(
        program.as_str(),
        "/usr/bin/php" | "/opt/lpanel/tools/bin/wp" | "/opt/lpanel/tools/bin/composer"
    ) || program
        .strip_prefix("/usr/bin/php")
        .is_some_and(|version| lpanel_proto::validate::php_version_name(version).is_ok());
    allowed && argv.len() <= 64
}

pub(super) fn render(template: &str, vars: &Value) -> Result<String, ResponseError> {
    let mut environment = Environment::empty();
    environment.set_undefined_behavior(UndefinedBehavior::Strict);
    environment.set_keep_trailing_newline(true);
    let rendered = environment
        .render_str(template, vars)
        .map_err(|_| invalid_recipe())?;
    if rendered.len() > 64 * 1024 || rendered.contains('\0') {
        return Err(invalid_recipe());
    }
    Ok(rendered)
}

pub(super) fn render_argv(argv: &[String], vars: &Value) -> Result<Vec<String>, ResponseError> {
    let args: Vec<_> = argv
        .iter()
        .map(|arg| render(arg, vars))
        .collect::<Result<_, _>>()?;
    validate_argv(&args)?;
    Ok(args)
}

pub(super) fn validate_argv(argv: &[String]) -> Result<(), ResponseError> {
    if !command_template(argv)
        || argv
            .iter()
            .any(|arg| arg.len() > 4096 || arg.chars().any(char::is_control))
    {
        return Err(invalid_recipe());
    }
    Ok(())
}

pub(super) fn invalid_recipe() -> ResponseError {
    ResponseError::new(ErrorCode::Internal, "invalid embedded quick app recipe")
}
