//! The registry's whole lifecycle against a LIVE sequencer: deploy, init,
//! register, prove, a refused duplicate, slash, extend, erase — with the
//! membership tree rebuilt from the program's events, as a zone reader would.
//!
//! The registry is the payer's own, under a label drawn for the run: the
//! tree id is what the program makes of the two, so the registry starts
//! empty even when the program is reused.
//!
//! Skipped unless `LEZ_RLN_LOCAL_SEQUENCER` is set. It needs:
//!
//! - `LEE_WALLET_HOME_DIR`: a wallet whose config names the local sequencer;
//! - `LEZ_RLN_PAYER`: the genesis-funded account (deploys, pays, signs). It pays for every
//!   registration, so it is the holder that extends and erases;
//! - `LEZ_RLN_ACTIVE_DURATION_SECS` / `LEZ_RLN_GRACE_PERIOD_DURATION_SECS`: seconds, so extend and
//!   erase become legal within a few clock ticks;
//! - optional, `LEZ_RLN_ZONE_CHANNEL_ID_HEX`: the Zone channel id the config must then store;
//! - optional, `LEZ_RLN_INDEXER_URL`: an indexer of that chain whose event filter covers the
//!   program. Without it the events are rebuilt from the sequencer's own blocks
//!   (`zone::sequencer`), which is how it runs against `dev.sh`.
//!
//! Chain time is the head block's timestamp, so the two time-gated steps
//! each wait for it to pass a threshold rather than sleeping a fixed time.
//! An indexer trails the sequencer, so every reader check polls until the
//! events it needs are there. After each step the reader's root is compared
//! with a root folded from the leaves the chain should hold, and an RLN
//! proof made from the reader's path verifies against it.

use std::time::Duration;

use logos_lez_rln::{
    fold,
    fr_bytes::fr_to_bytes_le,
    proof_circuit::CIRCUIT_DEPTH,
    rln::{
        ProgramIds,
        client::{
            RegistryParams, RlnIdentity, Wallet, create_identity, erase_membership,
            extend_membership, init_wallet, load_program, membership_durations, read_chain_time_ms,
            read_config, read_membership, register_identity, resolve_payer, run_setup,
            slash_membership,
        },
        program_ids::hex_id,
    },
    zone::{MembershipSet, RlnEvent, indexer, proof_to_circuit, sequencer},
};
use nssa::AccountId;
use rln::prelude::{Fr, Hasher, PoseidonHash, RLNWitnessInput, hash_to_field_le};
use rln_layouts::{owner_tree_id, secs_to_millis};

const RATE_LIMIT: u64 = 100;
const ZERO_LEAF: [u8; 32] = [0u8; 32];

/// Where the reader takes the program's events from.
enum Events {
    Indexer(String),
    /// Rebuilt from the blocks of the wallet's sequencer.
    Sequencer,
}

impl Events {
    fn from_env() -> Self {
        indexer::indexer_url_from_env().map_or(Self::Sequencer, Self::Indexer)
    }

    async fn fetch(
        &self,
        wallet: &Wallet,
        program: &AccountId,
        tree_id: &[u8; 32],
    ) -> Result<Vec<RlnEvent>, String> {
        let events = match self {
            Self::Indexer(url) => indexer::fetch_all_events(url, program, tree_id).await?,
            Self::Sequencer => {
                sequencer::fetch_all_events(wallet.client(), program, tree_id).await?
            }
        };
        Ok(events.into_iter().map(|at| at.event).collect())
    }
}

/// The root of a tree holding `leaves` and zeros everywhere else, folded
/// without the reader (`logos_lez_rln::fold`).
fn expected_root(leaves: &[(u64, [u8; 32])]) -> [u8; 32] {
    fold::root(leaves.iter().map(|(index, leaf)| (index, leaf)))
}

/// The reader's root is the one of exactly `leaves`, and `member`'s path
/// from it makes an RLN proof that verifies against it.
fn assert_reader(
    set: &MembershipSet,
    leaves: &[(u64, [u8; 32])],
    member: &RlnIdentity,
    leaf: u64,
    step: &str,
) {
    assert_eq!(
        set.root(),
        expected_root(leaves),
        "{step}: the reader's root"
    );
    let proof = set.proof(leaf);
    assert_eq!(proof.leaf, member.leaf_bytes, "{step}: the member's leaf");
    let (merkle_proof, root) = proof_to_circuit(&proof);
    let epoch = hash_to_field_le(b"local-sequencer-epoch");
    let rln_identifier = hash_to_field_le(b"local-sequencer");
    let external_nullifier = Hasher::<PoseidonHash>::hash_pair(epoch, rln_identifier);
    let x = hash_to_field_le(step.as_bytes());
    let witness = RLNWitnessInput::new_single()
        .identity_secret(member.identity_secret.clone())
        .user_message_limit(Fr::from(RATE_LIMIT))
        .merkle_proof(merkle_proof)
        .x(x)
        .external_nullifier(external_nullifier)
        .message_id(Fr::from(0u64))
        .build()
        .expect("witness");
    let engine = logos_lez_rln::proof_circuit::engine();
    let (rln_proof, values) = engine.generate_proof(&witness).expect("proof generation");
    assert!(
        engine
            .verify_with_roots(&rln_proof, &values, &x, &[root])
            .expect("verification runs"),
        "{step}: the proof must verify against the reader's root"
    );
}

/// Poll chain time until it reads at least `threshold_ms`.
async fn wait_for_clock(wallet: &Wallet, threshold_ms: u64, what: &str) -> u64 {
    for _ in 0..600 {
        let now = read_chain_time_ms(wallet).await;
        if now >= threshold_ms {
            return now;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("{what}: chain time never reached {threshold_ms}");
}

/// Poll until the membership for `id_commitment` is absent.
async fn wait_for_membership_gone(
    wallet: &Wallet,
    programs: &ProgramIds,
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
    what: &str,
) {
    for _ in 0..120 {
        if read_membership(wallet, programs, tree_id, id_commitment)
            .await
            .is_none()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{what}: membership was never cleared");
}

/// Poll the event source until it gives `count` of the registry's events,
/// and return the set they build.
async fn wait_for_events(
    source: &Events,
    wallet: &Wallet,
    program: &AccountId,
    tree_id: &[u8; 32],
    count: usize,
    what: &str,
) -> MembershipSet {
    for _ in 0..240 {
        let events = source
            .fetch(wallet, program, tree_id)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        if events.len() >= count {
            assert_eq!(events.len(), count, "{what}: more events than actions");
            return MembershipSet::from_events(CIRCUIT_DEPTH, &events)
                .unwrap_or_else(|e| panic!("{what}: the events do not apply: {e}"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{what}: the event source never gave {count} events");
}

async fn register(
    wallet: &mut Wallet,
    programs: &ProgramIds,
    tree_id: &[u8; 32],
    payer: &AccountId,
) -> (RlnIdentity, u64) {
    let identity = create_identity(wallet, RATE_LIMIT).await;
    let leaf_index = register_identity(
        wallet,
        programs,
        tree_id,
        &identity.id_commitment_bytes,
        payer,
        RATE_LIMIT,
    )
    .await
    .expect("the membership never appeared on-chain");
    (identity, leaf_index)
}

async fn native_balance(wallet: &Wallet, id: &AccountId) -> u128 {
    wallet.get_account_balance(*id).await.expect("balance read")
}

#[tokio::test]
async fn registry_lifecycle_on_a_live_sequencer() {
    if std::env::var_os("LEZ_RLN_LOCAL_SEQUENCER").is_none() {
        eprintln!("LEZ_RLN_LOCAL_SEQUENCER not set; skipping (run tools/e2e-local.sh)");
        return;
    }
    let source = Events::from_env();
    match &source {
        Events::Indexer(url) => println!("Events: the indexer at {url}"),
        Events::Sequencer => println!("Events: rebuilt from the sequencer's blocks"),
    }
    let (active_sec, grace_sec) = membership_durations();
    assert!(
        active_sec <= 60 && grace_sec <= 300,
        "set LEZ_RLN_ACTIVE_DURATION_SECS / LEZ_RLN_GRACE_PERIOD_DURATION_SECS to seconds, \
         or extend and erase cannot be exercised in one run"
    );

    let tree_label = rand_bytes();
    let mut wallet = init_wallet().await;
    let registration_program = load_program();
    let payer = resolve_payer();
    let params = RegistryParams::from_env();

    // ── deploy + init ─────────────────────────────────────────────────
    let registry = run_setup(
        &mut wallet,
        &registration_program,
        &tree_label,
        &params,
        None,
    )
    .await;
    let (programs, tree_id) = (registry.programs, registry.tree_id);
    println!(
        "Registry: tree {} program {}",
        hex::encode(tree_id),
        hex_id(&programs.registration)
    );
    assert_eq!(registry.owner, payer);
    assert_eq!(tree_id, owner_tree_id(payer.value(), &tree_label));
    let config = read_config(&wallet, &programs, &tree_id).await;
    assert_eq!(config.tree_id, tree_id);
    assert_eq!(config.active_duration_for_new_memberships_sec, active_sec);
    assert_eq!(
        config.zone_channel_id, params.zone_channel_id,
        "the config stores the Zone channel Initialize named"
    );
    assert_eq!(config.total_registrations, 0);
    assert_eq!(config.next_index, 0);
    let treasury = AccountId::new(config.treasury_account_id);
    let price = config.price_per_unit * u128::from(RATE_LIMIT);

    // ── register three members ────────────────────────────────────────
    let treasury_before = native_balance(&wallet, &treasury).await;
    let (member_a, leaf_a) = register(&mut wallet, &programs, &tree_id, &payer).await;
    let (member_b, leaf_b) = register(&mut wallet, &programs, &tree_id, &payer).await;
    let (member_c, leaf_c) = register(&mut wallet, &programs, &tree_id, &payer).await;
    assert_eq!((leaf_a, leaf_b, leaf_c), (0, 1, 2));
    let config = read_config(&wallet, &programs, &tree_id).await;
    assert_eq!(config.total_registrations, 3);
    assert_eq!(config.current_total_rate_limit, 3 * RATE_LIMIT);
    assert_eq!(config.next_index, 3);
    assert_eq!(
        native_balance(&wallet, &treasury).await,
        treasury_before + 3 * price,
        "the treasury is credited the price of every registration"
    );
    let membership_a = read_membership(&wallet, &programs, &tree_id, &member_a.id_commitment_bytes)
        .await
        .expect("member A is registered");
    assert_eq!(membership_a.rate_limit, RATE_LIMIT);
    assert_eq!(membership_a.leaf_index, leaf_a);
    assert_eq!(
        membership_a.holder,
        *payer.value(),
        "the payer of a registration is the membership's holder"
    );

    let set = wait_for_events(
        &source,
        &wallet,
        &programs.registration,
        &tree_id,
        3,
        "three registrations",
    )
    .await;
    for (member, leaf) in [
        (&member_a, leaf_a),
        (&member_b, leaf_b),
        (&member_c, leaf_c),
    ] {
        assert_eq!(
            set.leaf_index_of(&member.id_commitment_bytes),
            Some(leaf),
            "the reader places each member where the chain assigned it"
        );
    }
    assert_eq!(
        set.member(&member_a.id_commitment_bytes)
            .unwrap()
            .expiry_timestamp_ms,
        membership_a.expiry_timestamp_ms(),
        "Registered carries the expiry the chain stored"
    );

    assert_reader(
        &set,
        &[
            (leaf_a, member_a.leaf_bytes),
            (leaf_b, member_b.leaf_bytes),
            (leaf_c, member_c.leaf_bytes),
        ],
        &member_a,
        leaf_a,
        "three registrations",
    );

    // ── a duplicate registration is refused ───────────────────────────
    assert_eq!(
        register_identity(
            &mut wallet,
            &programs,
            &tree_id,
            &member_a.id_commitment_bytes,
            &payer,
            RATE_LIMIT,
        )
        .await,
        None,
        "re-registering an existing commitment must not create a membership"
    );
    let config = read_config(&wallet, &programs, &tree_id).await;
    assert_eq!(config.total_registrations, 3);
    assert_eq!(
        config.next_index, 3,
        "a refused registration takes no index"
    );
    assert!(
        read_membership(&wallet, &programs, &tree_id, &member_a.id_commitment_bytes)
            .await
            .is_some(),
        "still registered"
    );

    // ── slash C by revealing its secret; C may then register again ────
    let secret_c = fr_to_bytes_le(&member_c.identity_secret);
    slash_membership(
        &mut wallet,
        &programs,
        &tree_id,
        &secret_c,
        &member_c.id_commitment_bytes,
        &payer,
    )
    .await;
    wait_for_membership_gone(
        &wallet,
        &programs,
        &tree_id,
        &member_c.id_commitment_bytes,
        "slash",
    )
    .await;
    let config = read_config(&wallet, &programs, &tree_id).await;
    assert_eq!(config.total_registrations, 2);
    assert_eq!(config.current_total_rate_limit, 2 * RATE_LIMIT);
    let leaf_c_again = register_identity(
        &mut wallet,
        &programs,
        &tree_id,
        &member_c.id_commitment_bytes,
        &payer,
        RATE_LIMIT,
    )
    .await
    .expect("C's second membership never appeared on-chain");
    assert_eq!(
        leaf_c_again, 3,
        "a slashed commitment registers at a new leaf"
    );

    // The refused duplicate emitted nothing: Registered ×3, Slashed, Registered.
    let set = wait_for_events(
        &source,
        &wallet,
        &programs.registration,
        &tree_id,
        5,
        "slash and re-register",
    )
    .await;
    assert_eq!(
        set.proof(leaf_c).leaf,
        ZERO_LEAF,
        "a slashed leaf is zeroed"
    );
    assert_eq!(
        set.leaf_index_of(&member_c.id_commitment_bytes),
        Some(leaf_c_again)
    );
    let live = [
        (leaf_a, member_a.leaf_bytes),
        (leaf_b, member_b.leaf_bytes),
        (leaf_c_again, member_c.leaf_bytes),
    ];
    assert_reader(
        &set,
        &live,
        &member_c,
        leaf_c_again,
        "slash and re-register",
    );

    // ── extend A once its grace period opens ──────────────────────────
    let start_a = membership_a.grace_period_start_timestamp_ms;
    wait_for_clock(&wallet, start_a, "extend").await;
    let treasury_before = native_balance(&wallet, &treasury).await;
    extend_membership(
        &mut wallet,
        &programs,
        &tree_id,
        &member_a.id_commitment_bytes,
        &payer,
    )
    .await;
    let renewed_start = start_a + secs_to_millis(grace_sec) + secs_to_millis(active_sec);
    for _ in 0..120 {
        let membership =
            read_membership(&wallet, &programs, &tree_id, &member_a.id_commitment_bytes)
                .await
                .expect("A stays registered");
        if membership.grace_period_start_timestamp_ms == renewed_start {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let renewed_a = read_membership(&wallet, &programs, &tree_id, &member_a.id_commitment_bytes)
        .await
        .expect("A stays registered");
    assert_eq!(
        renewed_a.grace_period_start_timestamp_ms, renewed_start,
        "extend pushes the grace window out by one grace + one active period"
    );
    assert_eq!(
        native_balance(&wallet, &treasury).await,
        treasury_before + price,
        "renewal is priced like a registration"
    );
    let set = wait_for_events(
        &source,
        &wallet,
        &programs.registration,
        &tree_id,
        6,
        "extend",
    )
    .await;
    assert_eq!(
        set.member(&member_a.id_commitment_bytes)
            .unwrap()
            .expiry_timestamp_ms,
        renewed_a.expiry_timestamp_ms(),
        "Extended carries the expiry the chain stored"
    );
    assert_reader(&set, &live, &member_a, leaf_a, "extend");

    // ── erase B once it has expired ───────────────────────────────────
    let membership_b = read_membership(&wallet, &programs, &tree_id, &member_b.id_commitment_bytes)
        .await
        .expect("B is registered");
    let expiry_b = membership_b.expiry_timestamp_ms();
    wait_for_clock(&wallet, expiry_b, "erase").await;
    erase_membership(
        &mut wallet,
        &programs,
        &tree_id,
        &member_b.id_commitment_bytes,
        &payer,
    )
    .await;
    wait_for_membership_gone(
        &wallet,
        &programs,
        &tree_id,
        &member_b.id_commitment_bytes,
        "erase",
    )
    .await;
    let config = read_config(&wallet, &programs, &tree_id).await;
    assert_eq!(config.total_registrations, 2);
    assert_eq!(config.current_total_rate_limit, 2 * RATE_LIMIT);

    let mut set = wait_for_events(
        &source,
        &wallet,
        &programs.registration,
        &tree_id,
        7,
        "erase",
    )
    .await;
    set.expire(expiry_b);
    assert_eq!(
        set.proof(leaf_b).leaf,
        ZERO_LEAF,
        "an erased leaf is zeroed"
    );
    assert_reader(
        &set,
        &[
            (leaf_a, member_a.leaf_bytes),
            (leaf_c_again, member_c.leaf_bytes),
        ],
        &member_a,
        leaf_a,
        "erase",
    );
}

fn rand_bytes() -> [u8; 32] {
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    let mut seed = [0u8; 32];
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos()
        .to_le_bytes();
    seed[..16].copy_from_slice(&nanos);
    seed[16..24].copy_from_slice(&std::process::id().to_le_bytes()[..4].repeat(2));
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let mut out = [0u8; 32];
    rng.fill_bytes(&mut out);
    out
}
