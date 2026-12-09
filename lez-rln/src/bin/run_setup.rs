//! Deploy (or reuse) the registration program, record its id, and initialize
//! the RLN registry its owner holds under `LEZ_RLN_TREE_LABEL`.
//!
//! The owner signs `Initialize`: `LEZ_RLN_REGISTRY_OWNER`, or the payer. The
//! tree id is made of the owner and the label, so it is printed here, not
//! given; a `LEZ_RLN_TREE_ID_HEX` naming another tree is refused before
//! anything is sent.
//!
//! A program named by `LEZ_RLN_REGISTRATION_PROGRAM_ID` or by the tree's
//! `programs_<tree>.json` record is reused when its header carries the local
//! binary's image id; otherwise it is deployed. Re-running against an
//! initialized tree changes nothing.
//!
//! `LEZ_RLN_ZONE_CHANNEL_ID_HEX` (64 hex characters) names the Zone channel on
//! Bedrock that carries the registry's batches; the config stores it for the
//! registry's life. Unset, the registry names none (all zeros), which suits a
//! local chain with no zone behind it.
//!
//! With `LEZ_RLN_DEPLOY_SECRET_FILE` and `LEZ_RLN_DEPLOY_NAME` the program,
//! the owner and the treasury are the accounts that deployment derives
//! (`rln::deploy_keys`); `deploy_plan` does the same for a whole plan.
//!
//! ```bash
//! source dev/env.sh && cargo run --bin run_setup
//! ```

use logos_lez_rln::rln::{
    client::{
        RegistryParams, TREE_ID_ENV, init_wallet, initial_key_of, load_program, read_config,
        registry_owner, resolve_payer, run_setup, save_payment_account, tree_label_from_env,
    },
    deploy_keys::DeployKeys,
    derive_config_account,
    program_ids::hex_id,
};
use rln_layouts::owner_tree_id;

#[tokio::main]
async fn main() {
    let payer = resolve_payer();
    let keys = DeployKeys::from_env().unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let tree_label = tree_label_from_env();
    let params = RegistryParams::from_env();
    let mut wallet_core = init_wallet().await;
    let registration_program = load_program();

    let owner = registry_owner(&mut wallet_core, keys.as_ref());
    let tree_id = owner_tree_id(owner.value(), &tree_label);
    if let Ok(named) = std::env::var(TREE_ID_ENV)
        && named != hex::encode(tree_id)
    {
        eprintln!(
            "{TREE_ID_ENV} is {named}, but the registry {owner} owns under this label is {}.\n\
             A tree id is no longer chosen: it follows from the account that signs Initialize \
             and LEZ_RLN_TREE_LABEL.",
            hex::encode(tree_id)
        );
        std::process::exit(2);
    }

    println!("=== RLN Setup ===\n");
    let registry = run_setup(
        &mut wallet_core,
        &registration_program,
        &tree_label,
        &params,
        keys.as_ref(),
    )
    .await;
    let programs = registry.programs;

    save_payment_account(&tree_id, &payer);
    println!("Payment account saved: {payer}");
    println!(
        "Payer public key: {}",
        initial_key_of(&wallet_core, payer, "payer")
    );
    println!("Registry owner:       {}", registry.owner);
    println!("Tree id:              {}", hex::encode(registry.tree_id));
    println!("Registration program: {}", hex_id(&programs.registration));
    println!(
        "Config account:       {}",
        derive_config_account(&programs.registration, &tree_id)
    );
    // Read back: a registry that was already initialized keeps the channel
    // it was created with, whatever the environment names now.
    let config = read_config(&wallet_core, &programs, &tree_id).await;
    println!(
        "Zone channel:         {}",
        hex::encode(config.zone_channel_id)
    );
}
