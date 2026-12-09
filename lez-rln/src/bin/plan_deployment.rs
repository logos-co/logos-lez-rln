//! Print the plan of a deployment: every id it will have, before any of it
//! is on chain. Reads no chain and no wallet.
//!
//! The ids are a function of the deployment's secret, its name and the
//! registries' labels (`rln::deploy_keys`, `rln::deploy_plan`). The output is
//! public: account ids and initial keys, safe to commit into a network preset.
//!
//! ```bash
//! LEZ_RLN_DEPLOY_SECRET_FILE=<file> LEZ_RLN_DEPLOY_NAME=<name> \
//!   cargo run --bin plan_deployment -- \
//!     --registry relay:100:600:<relay channel id> --registry mix:20:100:<mix channel id>
//! ```
//!
//! `--registry <label>[:<min rate>:<max rate>][:<zone channel id>]` plans one
//! registry; repeat it for more. Bounds default to `LEZ_RLN_MIN_RATE_LIMIT` /
//! `LEZ_RLN_MAX_RATE_LIMIT`, durations to `LEZ_RLN_ACTIVE_DURATION_SECS` /
//! `LEZ_RLN_GRACE_PERIOD_DURATION_SECS`, as `run_setup` reads them.
//!
//! The Zone channel id (64 hex characters) names the channel on Bedrock that
//! carries the registry's batches. A registry that gives none takes
//! `LEZ_RLN_ZONE_CHANNEL_ID_HEX`, and with that unset names no channel (all
//! zeros), which is said on stderr: `Initialize` writes it for the registry's
//! life.
//!
//! `LEZ_RLN_PAYER_KEY_FILE` names a file holding the payer's own account
//! secret (64 hex characters): the plan then names that account as the payer
//! to fund, in place of the one the deployment secret derives. No id changes.
//!
//! Run from `lez-rln/` with the guest binary built and the plan records its
//! image id, which `deploy_plan` then holds a deploy to. Without it the plan
//! records none: the ids do not depend on the code.

use logos_lez_rln::rln::{
    client::{NO_ZONE_CHANNEL_ID, RegistryParams, ZONE_CHANNEL_ID_ENV, registration_binary},
    deploy_keys::{
        DEPLOY_NAME_ENV, DEPLOY_SECRET_FILE_ENV, DeployKeys, PAYER_KEY_FILE_ENV, payer_key_from_env,
    },
    deploy_plan::{DeploymentPlan, RegistrySpec},
};
use nssa::program::Program;

fn usage() -> ! {
    eprintln!(
        "usage: plan_deployment --registry <label>[:<min rate>:<max rate>][:<zone channel id>] \
         [--registry ...]\n\
         \n\
         {DEPLOY_SECRET_FILE_ENV} names the file holding the deployment secret (64 hex\n\
         characters); {DEPLOY_NAME_ENV} names the deployment; {PAYER_KEY_FILE_ENV},\n\
         when set, a file holding the payer's own account secret; {ZONE_CHANNEL_ID_ENV},\n\
         when set, the Zone channel id (64 hex characters) of a registry that gives none."
    );
    std::process::exit(2);
}

fn fail(message: &str) -> ! {
    eprintln!("plan_deployment: {message}");
    std::process::exit(2);
}

/// The image id of the guest binary at `path`, when it is there.
fn image_id(path: &str) -> Option<nssa_core::program::ProgramId> {
    let bytecode = std::fs::read(path).ok()?;
    let program = Program::new(bytecode.into())
        .unwrap_or_else(|e| fail(&format!("{path} is not a program binary: {e:?}")));
    Some(program.id())
}

fn main() {
    let defaults = RegistryParams::from_env();
    let mut registries = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--registry" => {
                let raw = args.next().unwrap_or_else(|| usage());
                registries.push(RegistrySpec::parse(&raw, defaults).unwrap_or_else(|e| fail(&e)));
            }
            _ => usage(),
        }
    }
    for registry in &registries {
        if registry.params.zone_channel_id == NO_ZONE_CHANNEL_ID {
            eprintln!(
                "plan_deployment: the registry {:?} names no Zone channel (all zeros): give \
                 one in --registry or in {ZONE_CHANNEL_ID_ENV} if a zone is to read it",
                registry.label
            );
        }
    }
    let keys = DeployKeys::from_env()
        .unwrap_or_else(|e| fail(&e))
        .unwrap_or_else(|| fail(&format!("{DEPLOY_SECRET_FILE_ENV} is not set")));
    let payer_key = payer_key_from_env().unwrap_or_else(|e| fail(&e));
    let plan = DeploymentPlan::derive(&keys, &registries).unwrap_or_else(|e| fail(&e));
    let plan = match &payer_key {
        Some(key) => plan.paid_by(key),
        None => plan,
    };

    let binary = registration_binary();
    let image = image_id(&binary);
    if image.is_none() {
        eprintln!("plan_deployment: no guest binary at {binary}; the plan records no image id");
    }
    let json = plan.to_json(image.as_ref());
    println!(
        "{}",
        serde_json::to_string_pretty(&json).expect("a plan serializes")
    );
}
