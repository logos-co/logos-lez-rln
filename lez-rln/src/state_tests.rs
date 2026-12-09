//! State-level tests for the RLN registration program.
//!
//! Every test drives the real guest `.bin` through `V03State`, the same state
//! machine the sequencer runs, so a transaction here is delivered to its
//! actors exactly as it would be on chain.
//!
//! The program sits at a fixed header account (`REG_ID`), seeded with
//! `V03State::with_programs_at` the way a deployer's `CreateHeader` would
//! place it; every PDA hangs off `REG_ID`. The registry belongs to `owner()`,
//! who signs `Initialize` at its own account, and `TREE_ID` is what the
//! program makes of that account and `TREE_LABEL`. A transaction sends one
//! message to one actor and declares every actor the program will touch; an
//! actor that does not exist yet is admitted by the PDA seed it is derived
//! from, as the host client does. Chain time is the block timestamp a
//! transaction is applied at (`TestSetup::now_ms`), and every time-dependent
//! message carries it as `now_ms`, read just before the transaction is built,
//! as the host client does.
//!
//! There is no tree on chain. The config gives each registration its next
//! leaf index and every action emits an event; `TestSetup::apply` records the
//! events a transaction emitted, and a reader (`crate::zone::MembershipSet`)
//! rebuilds the tree from them.
//!
//! Run (the suite is feature-gated; see `lez-rln/CLAUDE.md`):
//! ```bash
//! RISC0_DEV_MODE=1 cargo test --release --features rc5-state-tests
//! ```

/// Fixtures shared by `state_tests` and `cycle_harness`.
pub(crate) mod fixtures {
    use std::{collections::BTreeMap, fs, path::PathBuf};

    use borsh::BorshSerialize;
    use nssa::{
        AccountId, Actor, ActorState, PublicAccountEvidence, PublicTransaction, V03State,
        ValidatedStateDiff,
        error::LeeError,
        program::Program,
        public_transaction::Message as TxMessage,
        test_utils::{TestSigner, signed_by, witness_for},
    };
    use nssa_core::{
        native_token::{NATIVE_TOKEN_PROGRAM_ID, encode_balance},
        program::{PdaSeed, TransactionEvent},
    };
    use rln_layouts::{ConfigState, MembershipState, Message, RlnEvent};

    use crate::{
        rln::{config_seed, derive_config_account, derive_membership_account, membership_seed},
        zone::decode_transaction_events,
    };

    // ── deployment ─────────────────────────────────────────────────────

    /// Header account of the registration program.
    pub const REG_ID: AccountId = AccountId::new([0xA1; 32]);

    /// The label the owner names its registry by: "state-tests", zero-padded.
    pub const TREE_LABEL: [u8; 32] = *b"state-tests\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    /// The tree `owner()` creates under `TREE_LABEL`:
    /// `owner_tree_id(owner, TREE_LABEL)`, written out so every fixture can
    /// name it as a constant (`the_test_tree_is_the_owners`).
    pub const TREE_ID: [u8; 32] = [
        0x64, 0x69, 0x9e, 0x42, 0xc4, 0x81, 0x38, 0xb2, 0x63, 0x83, 0x88, 0xe5, 0x50, 0xff, 0x96,
        0x1a, 0xc4, 0x22, 0x19, 0x2f, 0x42, 0x96, 0x03, 0x82, 0x89, 0x62, 0x78, 0x64, 0xf2, 0xcf,
        0x95, 0x45,
    ];

    /// The Zone channel every registry here names. The program stores it and
    /// never reads it.
    pub const ZONE_CHANNEL_ID: [u8; 32] = [0x2C; 32];

    pub const PRICE_PER_UNIT: u128 = 10_000;
    pub const DEFAULT_MAX_TOTAL_RATE_LIMIT: u64 = 1_000_000;
    pub const DEFAULT_MIN_RATE_LIMIT: u64 = 100;
    pub const DEFAULT_MAX_RATE_LIMIT: u64 = 600;

    /// Non-zero so time-travel tests can reason about past and future.
    pub const GENESIS_TIMESTAMP_MS: u64 = 1_700_000_000_000;

    /// Compressed durations (1 h active, 10 min grace) for expiration tests.
    pub const DEFAULT_ACTIVE_DURATION_SEC: u32 = 3_600;
    pub const DEFAULT_GRACE_PERIOD_DURATION_SEC: u32 = 600;
    pub const ACTIVE_MS: u64 = rln_layouts::secs_to_millis(DEFAULT_ACTIVE_DURATION_SEC);
    pub const GRACE_MS: u64 = rln_layouts::secs_to_millis(DEFAULT_GRACE_PERIOD_DURATION_SEC);

    /// Covers a registration at the default rate limit plus a renewal, with
    /// room left over so a debit is observable.
    pub const DEFAULT_PAYER_BALANCE: u128 = 10_000_000;

    /// `fee_core::market::MAX_GAS_EXEC`: one gas per cycle, summed over every
    /// session of a transaction.
    pub const MAX_GAS_EXEC: u64 = 10_000_000;

    // ── guest binary ───────────────────────────────────────────────────

    /// Directory holding the guest `.bin` under test: the `docker/` dir the
    /// deploy host reads, or `LEZ_RLN_GUEST_DIR` to test a fresh build without
    /// overwriting the artifacts `verify.sh` compares against.
    pub fn guest_binary_dir() -> PathBuf {
        match std::env::var_os("LEZ_RLN_GUEST_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("methods/guest/target/riscv32im-risc0-zkvm-elf/docker"),
        }
    }

    pub fn load_program(name: &str) -> Option<Program> {
        let bytes = fs::read(guest_binary_dir().join(format!("{name}.bin"))).ok()?;
        Program::new(bytes.into()).ok()
    }

    pub fn load_registration() -> Option<Program> {
        load_program("rln_registration")
    }

    /// Fresh state with the program at its header account.
    pub fn state_with_program() -> Option<V03State> {
        let registration = load_registration()?;
        Some(V03State::new().with_programs_at([(REG_ID, registration, true)]))
    }

    // ── keys and balances ──────────────────────────────────────────────

    pub fn keypair(seed: u8) -> (TestSigner, AccountId) {
        let key = TestSigner::new(seed);
        let id = key.account_id();
        (key, id)
    }

    /// The registry's owner: signs `Initialize`, and its account is half of
    /// what `TREE_ID` is made of.
    pub fn owner() -> (TestSigner, AccountId) {
        keypair(3)
    }

    /// The registration program at `account`: where a signed `Initialize`
    /// enters.
    pub fn owner_actor(account: &AccountId) -> Actor {
        Actor::new(*account, REG_ID)
    }

    /// Set an account's native balance. No program can mint native balance,
    /// hence the escape hatch. Only the balance changes: the nonce and the
    /// signing key the account has rotated to stay.
    pub fn fund_native(state: &mut V03State, account_id: &AccountId, balance: u128) {
        let account = state
            .get_account_by_id(*account_id)
            .with_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(balance));
        state.force_insert_account(*account_id, account);
    }

    pub fn native_balance(state: &V03State, account_id: &AccountId) -> u128 {
        state
            .get_account_by_id(*account_id)
            .data
            .native_balance()
            .expect("native balance decodes")
    }

    // ── actors ─────────────────────────────────────────────────────────

    pub fn config_actor(tree_id: &[u8; 32]) -> Actor {
        Actor::new(derive_config_account(&REG_ID, tree_id), REG_ID)
    }

    pub fn membership_actor(tree_id: &[u8; 32], id_commitment: &[u8; 32]) -> Actor {
        Actor::new(
            derive_membership_account(&REG_ID, tree_id, id_commitment),
            REG_ID,
        )
    }

    /// Admission for a PDA of the registration program that does not exist
    /// on chain yet.
    pub fn pda_evidence(seed: [u8; 32]) -> PublicAccountEvidence {
        PublicAccountEvidence::Pda {
            program: REG_ID,
            seed: PdaSeed::new(seed),
        }
    }

    // ── readers ────────────────────────────────────────────────────────

    pub fn actor_state(state: &V03State, actor: Actor) -> Vec<u8> {
        state
            .get_account_by_id(actor.account_id)
            .data
            .actor_state(actor.program_account_id)
            .to_vec()
    }

    pub fn config_bytes(state: &V03State) -> Vec<u8> {
        actor_state(state, config_actor(&TREE_ID))
    }

    pub fn config_of(state: &V03State, tree_id: &[u8; 32]) -> ConfigState {
        borsh::from_slice(&actor_state(state, config_actor(tree_id))).expect("config state decodes")
    }

    pub fn config(state: &V03State) -> ConfigState {
        config_of(state, &TREE_ID)
    }

    /// Overwrite the config's actor state.
    pub fn set_config(state: &mut V03State, config: &ConfigState) {
        let actor = config_actor(&config.tree_id);
        let account = state.get_account_by_id(actor.account_id).with_actor_state(
            REG_ID,
            ActorState::from(borsh::to_vec(config).expect("config serializes")),
        );
        state.force_insert_account(actor.account_id, account);
    }

    pub fn membership_of(
        state: &V03State,
        tree_id: &[u8; 32],
        id_commitment: &[u8; 32],
    ) -> Option<MembershipState> {
        let bytes = actor_state(state, membership_actor(tree_id, id_commitment));
        (!bytes.is_empty()).then(|| borsh::from_slice(&bytes).expect("membership state decodes"))
    }

    pub fn membership(state: &V03State, id_commitment: &[u8; 32]) -> Option<MembershipState> {
        membership_of(state, &TREE_ID, id_commitment)
    }

    /// The leaf index the live membership of `id_commitment` records.
    pub fn leaf_index_of(state: &V03State, id_commitment: &[u8; 32]) -> Option<u64> {
        membership(state, id_commitment).map(|m| m.leaf_index)
    }

    // ── transactions ───────────────────────────────────────────────────

    /// A public transaction with one root message, signed by `signers`, each
    /// at its current nonce. A signer's declared actors are all `Signer`, as
    /// the host's mentions of a signing account declare them.
    pub fn public_tx(
        state: &V03State,
        root: Actor,
        public_actors: Vec<Actor>,
        evidence: Vec<PublicAccountEvidence>,
        message: impl BorshSerialize,
        signers: &[&TestSigner],
    ) -> PublicTransaction {
        let nonces: BTreeMap<AccountId, _> = signers
            .iter()
            .map(|key| {
                let id = key.account_id();
                (id, state.get_account_by_id(id).nonce)
            })
            .collect();
        let message = TxMessage::new(
            root,
            Program::serialize_message(message).expect("message serializes"),
            signed_by(public_actors, nonces.keys().copied()),
            nonces,
            None,
            evidence,
        );
        let witness = witness_for(&message, signers);
        PublicTransaction::new(message, witness)
    }

    /// `Initialize` with `TREE_LABEL`, every knob given.
    pub fn initialize_msg(
        treasury_id: &AccountId,
        max_total_rate_limit: u64,
        active_duration_sec: u32,
        grace_period_duration_sec: u32,
        (min_rate_limit, max_rate_limit): (u64, u64),
    ) -> Message {
        Message::Initialize {
            tree_label: TREE_LABEL,
            price_per_unit: PRICE_PER_UNIT,
            treasury_account_id: *treasury_id.value(),
            max_total_rate_limit,
            active_duration_for_new_memberships_sec: active_duration_sec,
            grace_period_duration_for_new_memberships_sec: grace_period_duration_sec,
            min_rate_limit,
            max_rate_limit,
            zone_channel_id: ZONE_CHANNEL_ID,
        }
    }

    /// `message` sent the way the host sends `Initialize`: to the program at
    /// the account of `signer`, which signs, declaring the config of
    /// `tree_id` with the evidence that admits it.
    pub fn signed_init_tx(
        state: &V03State,
        signer: &TestSigner,
        tree_id: &[u8; 32],
        message: Message,
    ) -> PublicTransaction {
        let account = signer.account_id();
        public_tx(
            state,
            owner_actor(&account),
            vec![owner_actor(&account), config_actor(tree_id)],
            vec![pda_evidence(config_seed(tree_id))],
            message,
            &[signer],
        )
    }

    pub fn init_config_tx(
        state: &V03State,
        treasury_id: &AccountId,
        max_total_rate_limit: u64,
        active_duration_sec: u32,
        grace_period_duration_sec: u32,
        bounds: (u64, u64),
    ) -> PublicTransaction {
        let (owner_key, _) = owner();
        signed_init_tx(
            state,
            &owner_key,
            &TREE_ID,
            initialize_msg(
                treasury_id,
                max_total_rate_limit,
                active_duration_sec,
                grace_period_duration_sec,
                bounds,
            ),
        )
    }

    pub struct TestSetup {
        pub state: V03State,
        /// Where the price is credited: a plain keyed account that exists on
        /// chain with no balance, as `run_setup`'s seed leaves it, so a
        /// transaction may declare it without evidence.
        pub treasury_id: AccountId,
        /// Signs register/extend/erase and pays the price from its native
        /// balance: the holder of every membership `register` creates.
        pub payer_id: AccountId,
        pub payer_key: TestSigner,
        /// Chain time: the timestamp of the block every transaction is
        /// applied in, and the `now_ms` time-dependent messages carry.
        pub now_ms: u64,
        /// Every event of the registration program a transaction applied
        /// through this setup emitted, in order: what a reader of this chain
        /// sees.
        pub events: Vec<RlnEvent>,
    }

    impl TestSetup {
        /// Apply `tx` in a block at `now_ms`; on success record the program's
        /// events and return every event the transaction emitted, of any
        /// program.
        pub fn apply_raw(
            &mut self,
            tx: &PublicTransaction,
        ) -> Result<Vec<TransactionEvent>, LeeError> {
            let raw = self
                .state
                .transition_from_public_transaction(tx, 1, self.now_ms)?;
            self.record(&raw);
            Ok(raw)
        }

        /// Apply `tx` in a block at `now_ms`; on success record and return
        /// the registration program's events.
        pub fn apply(&mut self, tx: &PublicTransaction) -> Result<Vec<RlnEvent>, LeeError> {
            let raw = self
                .state
                .transition_from_public_transaction(tx, 1, self.now_ms)?;
            Ok(self.record(&raw))
        }

        /// Include `tx` the way a sequencer does, under a `MAX_GAS_EXEC`
        /// declaration: a chargeable failure is kept in the block, its signers'
        /// nonces advance, and its effects — events included — are dropped.
        /// Returns the revert message, if any, and the program's events.
        pub fn include(&mut self, tx: &PublicTransaction) -> (Option<String>, Vec<RlnEvent>) {
            let (charge, diff) = ValidatedStateDiff::from_public_transaction_metered(
                tx,
                &self.state,
                1,
                self.now_ms,
                MAX_GAS_EXEC,
            );
            let diff = diff.expect("a correct proposer includes the transaction");
            let raw = self
                .state
                .apply_state_diff(diff)
                .expect("an included transaction's diff applies");
            (charge.revert, self.record(&raw))
        }

        fn record(&mut self, raw: &[TransactionEvent]) -> Vec<RlnEvent> {
            let events = decode_transaction_events(&REG_ID, raw)
                .expect("the program emits only events a reader decodes");
            self.events.extend(events.iter().cloned());
            events
        }
    }

    /// Program deployed, payer funded, treasury existing, config written.
    pub fn setup_with_bounds_and(
        max_total_rate_limit: u64,
        active_duration_sec: u32,
        grace_period_duration_sec: u32,
        bounds: (u64, u64),
    ) -> Option<TestSetup> {
        let (_, treasury_id) = keypair(1);
        let (payer_key, payer_id) = keypair(2);
        let mut state = state_with_program()?.with_empty_public_accounts([treasury_id]);
        fund_native(&mut state, &payer_id, DEFAULT_PAYER_BALANCE);
        let mut setup = TestSetup {
            state,
            treasury_id,
            payer_id,
            payer_key,
            now_ms: GENESIS_TIMESTAMP_MS,
            events: Vec::new(),
        };
        let tx = init_config_tx(
            &setup.state,
            &treasury_id,
            max_total_rate_limit,
            active_duration_sec,
            grace_period_duration_sec,
            bounds,
        );
        setup.apply(&tx).expect("Initialize should succeed");
        Some(setup)
    }

    pub fn setup_with(
        max_total_rate_limit: u64,
        active_duration_sec: u32,
        grace_period_duration_sec: u32,
    ) -> Option<TestSetup> {
        setup_with_bounds_and(
            max_total_rate_limit,
            active_duration_sec,
            grace_period_duration_sec,
            (DEFAULT_MIN_RATE_LIMIT, DEFAULT_MAX_RATE_LIMIT),
        )
    }

    pub fn setup() -> Option<TestSetup> {
        setup_with(
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
        )
    }

    /// A registry accepting `min..=max` with every other knob at its default.
    pub fn setup_with_bounds(min_rate_limit: u64, max_rate_limit: u64) -> Option<TestSetup> {
        setup_with_bounds_and(
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
            (min_rate_limit, max_rate_limit),
        )
    }

    /// `Register` as the host client sends it: paid by the setup's payer,
    /// dated by chain time.
    pub fn register_msg(setup: &TestSetup, id_commitment: [u8; 32], rate_limit: u64) -> Message {
        Message::Register {
            tree_id: TREE_ID,
            id_commitment,
            rate_limit,
            payer: *setup.payer_id.value(),
            now_ms: setup.now_ms,
        }
    }

    /// A `Register` transaction signed by `payer_key`, declaring `treasury`
    /// as the price's destination.
    pub fn register_tx_to(
        state: &V03State,
        payer_key: &TestSigner,
        treasury: &AccountId,
        msg: Message,
    ) -> PublicTransaction {
        let Message::Register {
            tree_id,
            id_commitment,
            payer,
            ..
        } = msg
        else {
            panic!("not a Register message");
        };
        public_tx(
            state,
            config_actor(&tree_id),
            vec![
                config_actor(&tree_id),
                membership_actor(&tree_id, &id_commitment),
                Actor::native_balance(AccountId::new(payer)),
                Actor::native_balance(*treasury),
            ],
            vec![pda_evidence(membership_seed(&tree_id, &id_commitment))],
            msg,
            &[payer_key],
        )
    }

    pub fn register_tx(setup: &TestSetup, msg: Message) -> PublicTransaction {
        register_tx_to(&setup.state, &setup.payer_key, &setup.treasury_id, msg)
    }

    /// Register `id_commitment`; panics on failure.
    pub fn register(setup: &mut TestSetup, id_commitment: [u8; 32], rate_limit: u64) {
        let tx = register_tx(setup, register_msg(setup, id_commitment, rate_limit));
        setup.apply(&tx).expect("Register should succeed");
    }

    pub fn slash_msg(identity_secret: [u8; 32], id_commitment: [u8; 32]) -> Message {
        Message::Slash {
            tree_id: TREE_ID,
            id_commitment,
            identity_secret,
        }
    }

    /// `msg` sent to the membership of `id_commitment`, which reaches the
    /// config, signed by `signers`. Each signer declares its native balance:
    /// the actor an account signs with, so the root call holds the grant
    /// over it, as the host's mention of a signing account's balance does.
    fn membership_tx(
        state: &V03State,
        tree_id: &[u8; 32],
        id_commitment: &[u8; 32],
        msg: Message,
        signers: &[&TestSigner],
    ) -> PublicTransaction {
        let mut actors = vec![
            membership_actor(tree_id, id_commitment),
            config_actor(tree_id),
        ];
        actors.extend(
            signers
                .iter()
                .map(|key| Actor::native_balance(key.account_id())),
        );
        public_tx(
            state,
            membership_actor(tree_id, id_commitment),
            actors,
            Vec::new(),
            msg,
            signers,
        )
    }

    /// Slash needs no signer: the identity secret is the authorization.
    pub fn slash_tx(state: &V03State, msg: Message) -> PublicTransaction {
        slash_tx_signed_by(state, &[], msg)
    }

    /// A `Slash` signed by `signers`, none of whom the program asks for.
    pub fn slash_tx_signed_by(
        state: &V03State,
        signers: &[&TestSigner],
        msg: Message,
    ) -> PublicTransaction {
        let Message::Slash {
            tree_id,
            id_commitment,
            ..
        } = msg
        else {
            panic!("not a Slash message");
        };
        membership_tx(state, &tree_id, &id_commitment, msg, signers)
    }

    pub fn extend_msg(setup: &TestSetup, payer: &AccountId, id_commitment: [u8; 32]) -> Message {
        Message::Extend {
            tree_id: TREE_ID,
            id_commitment,
            payer: *payer.value(),
            now_ms: setup.now_ms,
        }
    }

    /// Renewal is paid, so `payer_key` signs and is debited.
    pub fn extend_tx(setup: &TestSetup, payer_key: &TestSigner, msg: Message) -> PublicTransaction {
        let Message::Extend {
            tree_id,
            id_commitment,
            payer,
            ..
        } = msg
        else {
            panic!("not an Extend message");
        };
        public_tx(
            &setup.state,
            membership_actor(&tree_id, &id_commitment),
            vec![
                membership_actor(&tree_id, &id_commitment),
                config_actor(&tree_id),
                Actor::native_balance(AccountId::new(payer)),
                Actor::native_balance(setup.treasury_id),
            ],
            Vec::new(),
            msg,
            &[payer_key],
        )
    }

    pub fn erase_msg(setup: &TestSetup, id_commitment: [u8; 32]) -> Message {
        Message::Erase {
            tree_id: TREE_ID,
            id_commitment,
            now_ms: setup.now_ms,
        }
    }

    /// Erasing is the holder's: `signers` sign, and the program looks for
    /// the grant over the holder's native balance among theirs.
    pub fn erase_tx(state: &V03State, signers: &[&TestSigner], msg: Message) -> PublicTransaction {
        let Message::Erase {
            tree_id,
            id_commitment,
            ..
        } = msg
        else {
            panic!("not an Erase message");
        };
        membership_tx(state, &tree_id, &id_commitment, msg, signers)
    }
}

#[cfg(test)]
mod tests {
    use nssa::{
        AccountId, Actor, PublicTransaction, V03State, error::LeeError, test_utils::TestSigner,
    };
    use rand_chacha::ChaCha20Rng;
    use rln::prelude::{Fr, Hasher, IdentityKeys, PoseidonHash, RLNWitnessInput, hash_to_field_le};
    use rln_layouts::{
        CLOCK_CLAIM_TOLERANCE_MS, LEAF_CAPACITY, Message, config_seed,
        events::{Erased, Extended, Registered, RlnEvent, Slashed},
        exit::{EXIT_MEMBERSHIP_EXISTS, EXIT_RATE_LIMIT_FULL, EXIT_TREE_FULL, exit_code_name},
        label_seed, owner_tree_id,
    };

    use super::fixtures::*;
    use crate::{
        fr_bytes::{bytes_le_to_fr, fr_to_bytes_le},
        proof_circuit::{CIRCUIT_DEPTH, zero_ladder},
        rln::{
            CONFIG_OFFSET_ACTIVE_DURATION, CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT,
            CONFIG_OFFSET_GRACE_PERIOD_DURATION, CONFIG_OFFSET_MAX_RATE_LIMIT,
            CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT, CONFIG_OFFSET_MIN_RATE_LIMIT,
            CONFIG_OFFSET_NEXT_INDEX, CONFIG_OFFSET_PRICE_PER_UNIT,
            CONFIG_OFFSET_TOTAL_REGISTRATIONS, CONFIG_OFFSET_TREASURY_ACCOUNT_ID,
            CONFIG_OFFSET_TREE_ID, CONFIG_OFFSET_ZONE_CHANNEL_ID, CONFIG_SIZE,
            MEMBERSHIP_OFFSET_HOLDER, MEMBERSHIP_SIZE, client::registration_leaf,
            derive_config_account, derive_membership_account,
        },
        zone::{Change, MembershipSet, MerkleProof, for_registry, proof_to_circuit},
    };

    /// Cycles a whole transaction costs against `setup`, all sessions summed.
    fn whole_tx_cycles(setup: &TestSetup, tx: &PublicTransaction) -> u64 {
        let (_diff, charge) = nssa::ValidatedStateDiff::from_public_transaction_with_cycle_budget(
            tx,
            &setup.state,
            1,
            setup.now_ms,
            MAX_GAS_EXEC,
        )
        .expect("the transaction should execute within the ceiling");
        charge.cycles
    }

    /// A valid BN254 field element with `seed` in the lowest byte.
    fn valid_field_element(seed: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = seed;
        out
    }

    /// `(identity_secret, id_commitment)` with the commitment derived the way
    /// the slash path checks it: `id_commitment = Poseidon(identity_secret)`.
    fn slashable_identity(seed: u8) -> ([u8; 32], [u8; 32]) {
        let secret = valid_field_element(seed);
        let secret_fr = bytes_le_to_fr(&secret).expect("valid secret");
        (
            secret,
            fr_to_bytes_le(&Hasher::<PoseidonHash>::hash_single(secret_fr)),
        )
    }

    fn setup_or_skip() -> TestSetup {
        setup().unwrap_or_else(|| {
            panic!(
                "the guest .bin must be built and staged in {:?} (or LEZ_RLN_GUEST_DIR)",
                guest_binary_dir()
            )
        })
    }

    /// `result` is a guest halting with exit `code`.
    fn assert_exit<T: std::fmt::Debug>(result: Result<T, LeeError>, code: u8, what: &str) {
        match result {
            Err(LeeError::ProgramExitedWithCode { code: got, .. }) => assert_eq!(
                got,
                u32::from(code),
                "{what}: exit {got} ({:?}), expected {:?}",
                exit_code_name(got),
                exit_code_name(u32::from(code))
            ),
            other => panic!("{what}: expected exit {code}, got {other:?}"),
        }
    }

    /// Replace one field of a message, keeping every other.
    macro_rules! with_field {
        ($msg:expr, $variant:ident { $field:ident : $value:expr }) => {{
            let mut msg = $msg;
            match &mut msg {
                Message::$variant { $field, .. } => *$field = $value,
                _ => panic!(concat!("not a ", stringify!($variant), " message")),
            }
            msg
        }};
    }

    /// The membership set a reader of this chain derives from its events.
    fn reader(setup: &TestSetup) -> MembershipSet {
        MembershipSet::from_events(CIRCUIT_DEPTH, for_registry(&TREE_ID, &setup.events))
            .expect("the chain's events apply cleanly")
    }

    fn rate_commitment_fr(id_commitment: &[u8; 32], rate_limit: u64) -> Fr {
        bytes_le_to_fr(&registration_leaf(id_commitment, rate_limit)).expect("valid leaf")
    }

    /// Leaves a `dense_root` takes, from index 0.
    const DENSE_LEAVES: usize = 16;

    /// The root of a depth-`CIRCUIT_DEPTH` tree holding `leaves` from index
    /// 0 and nothing after them, computed independently of `MembershipSet`:
    /// the first `DENSE_LEAVES` hashed level by level, then folded with the
    /// empty subtree of each height above.
    fn dense_root(leaves: &[Fr]) -> [u8; 32] {
        assert!(leaves.len() <= DENSE_LEAVES);
        let mut level: Vec<Fr> = (0..DENSE_LEAVES)
            .map(|i| leaves.get(i).copied().unwrap_or(Fr::from(0u64)))
            .collect();
        let mut height = 0;
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|pair| Hasher::<PoseidonHash>::hash_pair(pair[0], pair[1]))
                .collect();
            height += 1;
        }
        let mut root = level[0];
        for empty in &zero_ladder()[height..CIRCUIT_DEPTH] {
            root = Hasher::<PoseidonHash>::hash_pair(root, *empty);
        }
        fr_to_bytes_le(&root)
    }

    // ====================================================================
    // Program loading and PDAs
    // ====================================================================

    #[test]
    fn test_rln_registration_program_loads() {
        assert!(
            load_registration().is_some(),
            "registration .bin must be built and staged in {:?}",
            guest_binary_dir()
        );
    }

    #[test]
    fn test_registration_pdas_are_distinct() {
        let config = derive_config_account(&REG_ID, &TREE_ID);
        let membership = derive_membership_account(&REG_ID, &TREE_ID, &valid_field_element(0x42));
        assert_ne!(config, membership);
        for id in [config, membership] {
            assert_ne!(id, REG_ID);
        }
    }

    // ====================================================================
    // Initialization
    // ====================================================================

    #[test]
    fn test_registration_init_creates_config() {
        let setup = setup_or_skip();
        let data = config_bytes(&setup.state);

        // Exact length first: ConfigState carries no version discriminator,
        // so its size is what tells this layout from any older one, and every
        // offset below is meaningless unless it holds.
        assert_eq!(
            data.len(),
            CONFIG_SIZE,
            "config state must be exactly CONFIG_SIZE bytes"
        );

        let u64_at = |off: usize| u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());

        assert_eq!(
            &data[CONFIG_OFFSET_TREE_ID..CONFIG_OFFSET_TREE_ID + 32],
            &TREE_ID
        );
        assert_eq!(
            u128::from_le_bytes(
                data[CONFIG_OFFSET_PRICE_PER_UNIT..CONFIG_OFFSET_PRICE_PER_UNIT + 16]
                    .try_into()
                    .unwrap()
            ),
            PRICE_PER_UNIT
        );
        assert_eq!(
            &data[CONFIG_OFFSET_TREASURY_ACCOUNT_ID..CONFIG_OFFSET_TREASURY_ACCOUNT_ID + 32],
            setup.treasury_id.value()
        );
        assert_eq!(u64_at(CONFIG_OFFSET_TOTAL_REGISTRATIONS), 0);
        assert_eq!(
            u64_at(CONFIG_OFFSET_MAX_TOTAL_RATE_LIMIT),
            DEFAULT_MAX_TOTAL_RATE_LIMIT
        );
        assert_eq!(u64_at(CONFIG_OFFSET_CURRENT_TOTAL_RATE_LIMIT), 0);
        assert_eq!(
            u32_at(CONFIG_OFFSET_ACTIVE_DURATION),
            DEFAULT_ACTIVE_DURATION_SEC
        );
        assert_eq!(
            u32_at(CONFIG_OFFSET_GRACE_PERIOD_DURATION),
            DEFAULT_GRACE_PERIOD_DURATION_SEC
        );
        assert_eq!(u64_at(CONFIG_OFFSET_MIN_RATE_LIMIT), DEFAULT_MIN_RATE_LIMIT);
        assert_eq!(u64_at(CONFIG_OFFSET_MAX_RATE_LIMIT), DEFAULT_MAX_RATE_LIMIT);
        assert_eq!(u64_at(CONFIG_OFFSET_NEXT_INDEX), 0, "no leaf assigned yet");
        assert_eq!(
            &data[CONFIG_OFFSET_ZONE_CHANNEL_ID..CONFIG_OFFSET_ZONE_CHANNEL_ID + 32],
            &ZONE_CHANNEL_ID
        );
    }

    /// The channel is the registry's own: two registries of one program each
    /// keep the one their `Initialize` named.
    #[test]
    fn each_registry_stores_its_own_zone_channel() {
        let (mut state, treasury_id) = bare_state();
        let (owner_key, owner_id) = owner();
        let other_label = label_seed("mix");
        let other_tree = owner_tree_id(owner_id.value(), &other_label);
        let other_channel = [0x3D; 32];
        assert_ne!(other_channel, ZONE_CHANNEL_ID);

        let ours = default_initialize(&treasury_id);
        let theirs = with_field!(
            with_field!(
                default_initialize(&treasury_id),
                Initialize {
                    tree_label: other_label
                }
            ),
            Initialize {
                zone_channel_id: other_channel
            }
        );
        for (tree_id, message) in [(TREE_ID, ours), (other_tree, theirs)] {
            let tx = signed_init_tx(&state, &owner_key, &tree_id, message);
            state
                .transition_from_public_transaction(&tx, 1, GENESIS_TIMESTAMP_MS)
                .expect("Initialize should succeed");
        }
        assert_eq!(config(&state).zone_channel_id, ZONE_CHANNEL_ID);
        assert_eq!(
            config_of(&state, &other_tree).zone_channel_id,
            other_channel
        );
    }

    /// Initialize writes the config and changes no member: no event.
    #[test]
    fn initialize_emits_no_event() {
        let setup = setup_or_skip();
        assert!(setup.events.is_empty(), "{:?}", setup.events);
    }

    #[test]
    fn test_registration_init_prevents_reinit() {
        let mut setup = setup_or_skip();
        let config_before = config_bytes(&setup.state);

        let (_, other_treasury) = keypair(9);
        let reinit = init_config_tx(
            &setup.state,
            &other_treasury,
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
            (DEFAULT_MIN_RATE_LIMIT, DEFAULT_MAX_RATE_LIMIT),
        );
        assert!(
            setup.apply(&reinit).is_err(),
            "Initialize must refuse a config state that already holds data"
        );
        assert_eq!(config_bytes(&setup.state), config_before);
    }

    /// `TREE_ID` is written out as a constant; this is what it stands for.
    #[test]
    fn the_test_tree_is_the_owners() {
        let (_, owner_id) = owner();
        assert_eq!(TREE_LABEL, label_seed("state-tests"));
        assert_eq!(TREE_ID, owner_tree_id(owner_id.value(), &TREE_LABEL));
    }

    /// The program deployed and the treasury existing: nothing initialized.
    fn bare_state() -> (V03State, AccountId) {
        let (_, treasury_id) = keypair(1);
        let state = state_with_program()
            .expect("the program should load")
            .with_empty_public_accounts([treasury_id]);
        (state, treasury_id)
    }

    fn default_initialize(treasury_id: &AccountId) -> Message {
        initialize_msg(
            treasury_id,
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
            (DEFAULT_MIN_RATE_LIMIT, DEFAULT_MAX_RATE_LIMIT),
        )
    }

    /// The config is reached by the program's own sync message, which
    /// carries the PDA's seed: that admits it, with no evidence from the
    /// transaction.
    #[test]
    fn initialize_admits_the_config_without_evidence() {
        let (mut state, treasury_id) = bare_state();
        let (owner_key, owner_id) = owner();
        let tx = public_tx(
            &state,
            owner_actor(&owner_id),
            vec![owner_actor(&owner_id), config_actor(&TREE_ID)],
            Vec::new(),
            default_initialize(&treasury_id),
            &[&owner_key],
        );
        state
            .transition_from_public_transaction(&tx, 1, GENESIS_TIMESTAMP_MS)
            .expect("the owner's Initialize should succeed");
        assert_eq!(config(&state).tree_id, TREE_ID);
    }

    /// SECURITY (registry squatting): `Initialize` used to go straight to the
    /// config, unsigned, so whoever knew a tree id could initialize it first
    /// with a treasury of their own. A config is a PDA: nothing signs for it,
    /// and the program refuses the route.
    #[test]
    fn an_unsigned_initialize_at_the_config_is_refused() {
        let (mut state, treasury_id) = bare_state();
        let tx = public_tx(
            &state,
            config_actor(&TREE_ID),
            vec![config_actor(&TREE_ID)],
            vec![pda_evidence(config_seed(&TREE_ID))],
            default_initialize(&treasury_id),
            &[],
        );
        let result = state.transition_from_public_transaction(&tx, 1, GENESIS_TIMESTAMP_MS);
        assert!(
            matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
            "an unsigned Initialize must fail in the guest, got {result:?}"
        );
        assert!(config_bytes(&state).is_empty());
    }

    /// The owner's account without the owner's signature is anybody's
    /// message: naming the account is not enough.
    #[test]
    fn initialize_at_the_owners_account_needs_its_signature() {
        let (_, treasury_id) = keypair(1);
        let (_, owner_id) = owner();
        // The owner exists on chain, so admission is not what refuses it.
        let mut state = state_with_program()
            .expect("the program should load")
            .with_empty_public_accounts([treasury_id, owner_id]);
        let tx = public_tx(
            &state,
            owner_actor(&owner_id),
            vec![owner_actor(&owner_id), config_actor(&TREE_ID)],
            vec![pda_evidence(config_seed(&TREE_ID))],
            default_initialize(&treasury_id),
            &[],
        );
        let result = state.transition_from_public_transaction(&tx, 1, GENESIS_TIMESTAMP_MS);
        assert!(
            matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
            "Initialize without the owner's signature must fail in the guest, got {result:?}"
        );
        assert!(config_bytes(&state).is_empty());
    }

    /// SECURITY (registry squatting): another account signing the same label
    /// gets a registry of its own, at another tree id. It cannot write the
    /// owner's config, and the owner's registry is still there to initialize.
    #[test]
    fn another_account_cannot_take_the_owners_tree() {
        let (mut state, treasury_id) = bare_state();
        let (squatter_key, squatter_id) = keypair(7);
        let (_, squatter_treasury) = keypair(8);
        let squatter_tree = owner_tree_id(squatter_id.value(), &TREE_LABEL);
        assert_ne!(squatter_tree, TREE_ID);

        // Aimed at the owner's config: the program forwards to the
        // squatter's own, which this transaction does not declare.
        let aimed = signed_init_tx(
            &state,
            &squatter_key,
            &TREE_ID,
            default_initialize(&squatter_treasury),
        );
        let result = state.transition_from_public_transaction(&aimed, 1, GENESIS_TIMESTAMP_MS);
        assert!(
            result.is_err(),
            "a stranger's Initialize must not reach the owner's config, got {result:?}"
        );
        assert!(config_bytes(&state).is_empty());

        // Declared honestly, it initializes the squatter's own registry.
        let own = signed_init_tx(
            &state,
            &squatter_key,
            &squatter_tree,
            default_initialize(&squatter_treasury),
        );
        state
            .transition_from_public_transaction(&own, 1, GENESIS_TIMESTAMP_MS)
            .expect("anyone may initialize a registry of their own");
        let theirs = config_of(&state, &squatter_tree);
        assert_eq!(theirs.tree_id, squatter_tree);
        assert_eq!(theirs.treasury_account_id, *squatter_treasury.value());
        assert!(config_bytes(&state).is_empty());

        // The owner's registry is untouched and still the owner's to make.
        let (owner_key, _) = owner();
        let honest = signed_init_tx(
            &state,
            &owner_key,
            &TREE_ID,
            default_initialize(&treasury_id),
        );
        state
            .transition_from_public_transaction(&honest, 1, GENESIS_TIMESTAMP_MS)
            .expect("the owner's Initialize should succeed");
        assert_eq!(config(&state).treasury_account_id, *treasury_id.value());
    }

    /// One owner, two labels: two registries on the same program.
    #[test]
    fn one_owner_holds_a_registry_per_label() {
        let (mut state, treasury_id) = bare_state();
        let (owner_key, owner_id) = owner();
        let other_label = label_seed("mix");
        let other_tree = owner_tree_id(owner_id.value(), &other_label);
        for (label, tree_id) in [(TREE_LABEL, TREE_ID), (other_label, other_tree)] {
            let message = with_field!(
                default_initialize(&treasury_id),
                Initialize { tree_label: label }
            );
            let tx = signed_init_tx(&state, &owner_key, &tree_id, message);
            state
                .transition_from_public_transaction(&tx, 1, GENESIS_TIMESTAMP_MS)
                .expect("Initialize should succeed");
        }
        assert_eq!(config(&state).tree_id, TREE_ID);
        assert_eq!(config_of(&state, &other_tree).tree_id, other_tree);
    }

    // ====================================================================
    // Register
    // ====================================================================

    /// A register emits exactly one event, from this program, carrying the
    /// commitment, the rate limit, the expiry the membership now has and the
    /// leaf index the config assigned.
    #[test]
    fn test_register_emits_registered() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        let raw = setup.apply_raw(&tx).expect("Register should succeed");

        let ours: Vec<_> = raw.iter().filter(|e| e.account_id == REG_ID).collect();
        assert_eq!(ours.len(), 1, "exactly one registration-program event");
        assert_eq!(ours[0].event.selector, Registered::SELECTOR);
        let event = Registered::from_bytes(&ours[0].event.data).expect("Registered decodes");
        let m = membership(&setup.state, &idc).expect("membership");
        assert_eq!(
            event,
            Registered {
                tree_id: TREE_ID,
                id_commitment: idc,
                rate_limit: 300,
                expiry_timestamp_ms: GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS,
                leaf_index: 0,
            }
        );
        assert_eq!(event.expiry_timestamp_ms, m.expiry_timestamp_ms());
        assert_eq!(event.leaf_index, m.leaf_index);
        assert_eq!(config(&setup.state).next_index, 1);
    }

    #[test]
    fn test_register_increments_total_registrations() {
        let mut setup = setup_or_skip();
        assert_eq!(config(&setup.state).total_registrations, 0);
        register(&mut setup, valid_field_element(0x42), 300);
        assert_eq!(config(&setup.state).total_registrations, 1);
    }

    #[test]
    fn test_register_creates_membership_pda() {
        let mut setup = setup_or_skip();
        let id_commitment = valid_field_element(0x42);
        register(&mut setup, id_commitment, 300);

        assert_eq!(
            actor_state(&setup.state, membership_actor(&TREE_ID, &id_commitment)).len(),
            MEMBERSHIP_SIZE
        );
        let m = membership(&setup.state, &id_commitment).expect("membership state exists");
        assert_eq!(m.leaf_index, 0);
        assert_eq!(m.rate_limit, 300);
        assert_eq!(m.id_commitment, id_commitment);
        assert_eq!(
            m.grace_period_start_timestamp_ms,
            GENESIS_TIMESTAMP_MS + ACTIVE_MS
        );
        assert_eq!(m.active_duration_sec, DEFAULT_ACTIVE_DURATION_SEC);
        assert_eq!(
            m.grace_period_duration_sec,
            DEFAULT_GRACE_PERIOD_DURATION_SEC
        );
    }

    /// The payer of a `Register` is recorded as the membership's holder,
    /// where an offset reader looks for it.
    #[test]
    fn register_records_the_payer_as_the_holder() {
        let mut setup = setup_or_skip();
        let (other_key, other_id) = keypair(7);
        fund_native(&mut setup.state, &other_id, DEFAULT_PAYER_BALANCE);
        let (idc_a, idc_b) = (valid_field_element(0x0A), valid_field_element(0x0B));

        register(&mut setup, idc_a, 100);
        let msg_b = with_field!(
            register_msg(&setup, idc_b, 100),
            Register {
                payer: *other_id.value()
            }
        );
        let tx_b = register_tx_to(&setup.state, &other_key, &setup.treasury_id, msg_b);
        setup
            .apply(&tx_b)
            .expect("Register paid by another account");

        for (idc, holder) in [(idc_a, setup.payer_id), (idc_b, other_id)] {
            let m = membership(&setup.state, &idc).expect("membership");
            assert_eq!(m.holder, *holder.value());
            let data = actor_state(&setup.state, membership_actor(&TREE_ID, &idc));
            assert_eq!(
                &data[MEMBERSHIP_OFFSET_HOLDER..MEMBERSHIP_OFFSET_HOLDER + 32],
                holder.value()
            );
        }
    }

    /// The config numbers registrations 0, 1, 2…: each membership records
    /// its index and each `Registered` event carries it.
    #[test]
    fn registrations_take_consecutive_leaf_indices() {
        let mut setup = setup_or_skip();
        let ids: Vec<[u8; 32]> = (1u8..=3).map(valid_field_element).collect();
        for idc in &ids {
            register(&mut setup, *idc, 100);
        }
        for (index, idc) in ids.iter().enumerate() {
            assert_eq!(leaf_index_of(&setup.state, idc), Some(index as u64));
        }
        let indices: Vec<u64> = setup
            .events
            .iter()
            .map(|e| {
                let RlnEvent::Registered(r) = e else {
                    panic!("only registrations happened, got {e:?}");
                };
                r.leaf_index
            })
            .collect();
        assert_eq!(indices, vec![0, 1, 2]);
        assert_eq!(config(&setup.state).next_index, 3);
    }

    /// `next_index` only advances, and a reader's tree has no leaf past
    /// `LEAF_CAPACITY - 1`: the last index is assigned, and then register
    /// refuses with an exit code (a stale view, charged what it ran).
    #[test]
    fn register_is_refused_once_every_leaf_index_is_assigned() {
        let mut setup = setup_or_skip();
        let mut last = config(&setup.state);
        last.next_index = LEAF_CAPACITY - 1;
        set_config(&mut setup.state, &last);

        let idc = valid_field_element(0xC1);
        register(&mut setup, idc, 100);
        assert_eq!(leaf_index_of(&setup.state, &idc), Some(LEAF_CAPACITY - 1));
        assert_eq!(config(&setup.state).next_index, LEAF_CAPACITY);

        let idc = valid_field_element(0xC2);
        let tx = register_tx(&setup, register_msg(&setup, idc, 100));
        assert_exit(
            setup.apply(&tx),
            EXIT_TREE_FULL,
            "a registration past the last leaf index",
        );
        assert!(membership(&setup.state, &idc).is_none());
        assert_eq!(config(&setup.state).next_index, LEAF_CAPACITY);
        assert_eq!(config(&setup.state).total_registrations, 1);
    }

    /// The config reaches the new membership by a sync message carrying its
    /// PDA seed, which admits it: a sender that can only name the account by
    /// id (a wallet module given plain account ids) can still register.
    #[test]
    fn register_admits_the_membership_without_evidence() {
        let mut setup = setup_or_skip();
        let id_commitment = valid_field_element(0x42);
        let msg = register_msg(&setup, id_commitment, 300);
        let tx = public_tx(
            &setup.state,
            config_actor(&TREE_ID),
            vec![
                config_actor(&TREE_ID),
                membership_actor(&TREE_ID, &id_commitment),
                Actor::native_balance(setup.payer_id),
                Actor::native_balance(setup.treasury_id),
            ],
            vec![],
            msg,
            &[&setup.payer_key],
        );
        setup
            .apply(&tx)
            .expect("Register without admission evidence should succeed");
        assert!(membership(&setup.state, &id_commitment).is_some());
    }

    /// The payer signs, but its native actor is declared without authority (a
    /// wallet mention whose `authorizes` is unset): the root call holds no
    /// grant over its balance, which is how the program knows the payer
    /// signed, so the program refuses before any payment is asked for and
    /// nothing registers.
    #[test]
    fn register_rejects_a_signing_payer_that_does_not_authorize() {
        use nssa::{
            Authority, program::Program, public_transaction::Message as TxMessage,
            test_utils::witness_for,
        };

        let mut setup = setup_or_skip();
        let id_commitment = valid_field_element(0x42);
        let payer = setup.payer_id;
        let message = TxMessage::new(
            config_actor(&TREE_ID),
            Program::serialize_message(register_msg(&setup, id_commitment, 300))
                .expect("message serializes"),
            vec![
                (config_actor(&TREE_ID), Authority::None),
                (membership_actor(&TREE_ID, &id_commitment), Authority::None),
                (Actor::native_balance(payer), Authority::None),
                (Actor::native_balance(setup.treasury_id), Authority::None),
            ],
            std::collections::BTreeMap::from([(payer, setup.state.get_account_by_id(payer).nonce)]),
            None,
            vec![],
        );
        let witness = witness_for(&message, &[&setup.payer_key]);
        let tx = PublicTransaction::new(message, witness);
        let result = setup.apply(&tx);
        assert!(
            matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
            "a payer that does not authorize must be refused by the guest, got {result:?}"
        );
        assert_eq!(native_balance(&setup.state, &payer), DEFAULT_PAYER_BALANCE);
        assert!(membership(&setup.state, &id_commitment).is_none());
    }

    /// The membership init guard is the ONLY duplicate check: the register
    /// handler does not dedupe. The refused registration takes no index and
    /// emits nothing.
    #[test]
    fn test_register_same_commitment_twice_fails() {
        let mut setup = setup_or_skip();
        let id_commitment = valid_field_element(0x42);
        register(&mut setup, id_commitment, 300);

        let payer_before = native_balance(&setup.state, &setup.payer_id);
        let events_before = setup.events.len();
        let tx = register_tx(&setup, register_msg(&setup, id_commitment, 300));
        assert_exit(
            setup.apply(&tx),
            EXIT_MEMBERSHIP_EXISTS,
            "a second registration of the same id_commitment",
        );
        assert_eq!(setup.events.len(), events_before, "no event");
        assert_eq!(native_balance(&setup.state, &setup.payer_id), payer_before);
        let config = config(&setup.state);
        assert_eq!(config.total_registrations, 1);
        assert_eq!(config.next_index, 1, "no index taken");
        assert_eq!(leaf_index_of(&setup.state, &id_commitment), Some(0));
    }

    /// A registration that fails for any reason leaves no trace.
    fn assert_register_refused(
        setup: &mut TestSetup,
        tx: &PublicTransaction,
        idc: &[u8; 32],
        what: &str,
    ) {
        let payer_before = native_balance(&setup.state, &setup.payer_id);
        let config_before = config_bytes(&setup.state);
        let events_before = setup.events.len();

        let result = setup.apply(tx);
        assert!(
            result.is_err(),
            "register with {what} must fail, got {result:?}"
        );

        assert!(
            membership(&setup.state, idc).is_none(),
            "{what}: no membership"
        );
        assert_eq!(
            config_bytes(&setup.state),
            config_before,
            "{what}: config untouched"
        );
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            payer_before,
            "{what}: payer not charged"
        );
        assert_eq!(setup.events.len(), events_before, "{what}: no event");
    }

    /// A transaction the chain includes but whose action reverts — a
    /// duplicate, a registration over the rate-limit capacity, one past the
    /// last leaf index — is charged and emits nothing: LEZ drops the events
    /// of a transaction that fails, and the config's `next_index` stays.
    #[test]
    fn a_reverted_registration_emits_nothing_and_keeps_the_next_index() {
        let mut setup = setup_with(
            400,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
        )
        .expect("setup");
        let idc = valid_field_element(0x42);
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        let (revert, events) = setup.include(&tx);
        assert_eq!(revert, None);
        assert_eq!(events.len(), 1, "the first registration emits");

        let full = {
            let mut config = config(&setup.state);
            config.next_index = LEAF_CAPACITY;
            config
        };
        // Checked in this order by the guest: capacity, leaf index, then the
        // membership's init guard; each case passes the checks before its own.
        let cases = [
            ("a duplicate", EXIT_MEMBERSHIP_EXISTS, None, idc, 100),
            (
                "over the rate-limit capacity",
                EXIT_RATE_LIMIT_FULL,
                None,
                valid_field_element(0x43),
                200,
            ),
            (
                "past the last leaf index",
                EXIT_TREE_FULL,
                Some(full),
                valid_field_element(0x44),
                100,
            ),
        ];
        for (what, code, config_override, idc, rate) in cases {
            if let Some(config) = &config_override {
                set_config(&mut setup.state, config);
            }
            let config_before = config(&setup.state);
            let tx = register_tx(&setup, register_msg(&setup, idc, rate));
            let (revert, events) = setup.include(&tx);
            let revert = revert.unwrap_or_else(|| panic!("{what}: the action must revert"));
            assert!(
                revert.contains(&format!("non-zero code {code} ")),
                "{what}: reverted with {revert:?}, expected exit {code}"
            );
            assert!(events.is_empty(), "{what}: emitted {events:?}");
            assert_eq!(
                config(&setup.state),
                config_before,
                "{what}: the config, next_index included, is untouched"
            );
        }
        assert_eq!(setup.events.len(), 1, "only the first registration emitted");
    }

    /// Two registrations built from the SAME pre-state — as two clients
    /// reading the chain at the same height would build them — both land when
    /// a block applies them back to back. Neither names an index, so neither
    /// can go stale because of the other: the config gives the first index 0
    /// and the second index 1.
    #[test]
    fn same_block_registrations_compose() {
        let mut setup = setup_or_skip();
        let (key_b, payer_b) = keypair(3);
        fund_native(&mut setup.state, &payer_b, DEFAULT_PAYER_BALANCE);
        let (idc_a, idc_b) = (valid_field_element(0x0A), valid_field_element(0x0B));

        let tx_a = register_tx(&setup, register_msg(&setup, idc_a, 100));
        let msg_b = with_field!(
            register_msg(&setup, idc_b, 200),
            Register {
                payer: *payer_b.value()
            }
        );
        let tx_b = register_tx_to(&setup.state, &key_b, &setup.treasury_id, msg_b);

        setup.apply(&tx_a).expect("first registration of the block");
        setup
            .apply(&tx_b)
            .expect("second registration, built from the same state");

        assert_eq!(leaf_index_of(&setup.state, &idc_a), Some(0));
        assert_eq!(leaf_index_of(&setup.state, &idc_b), Some(1));
        let set = reader(&setup);
        assert_eq!(
            set.root(),
            dense_root(&[
                rate_commitment_fr(&idc_a, 100),
                rate_commitment_fr(&idc_b, 200)
            ])
        );
        let config = config(&setup.state);
        assert_eq!(config.next_index, 2);
        assert_eq!(config.total_registrations, 2);
        assert_eq!(config.current_total_rate_limit, 300);
    }

    /// One program, two registries: each config numbers its own leaves from
    /// 0, every event names its `tree_id`, and a reader of one registry never
    /// sees the other's members.
    #[test]
    fn registries_sharing_a_program_keep_separate_indices() {
        let mut setup = setup_or_skip();
        let (owner_key, owner_id) = owner();
        let other_label = label_seed("mix");
        let other_tree = owner_tree_id(owner_id.value(), &other_label);
        let init = with_field!(
            initialize_msg(
                &setup.treasury_id,
                DEFAULT_MAX_TOTAL_RATE_LIMIT,
                DEFAULT_ACTIVE_DURATION_SEC,
                DEFAULT_GRACE_PERIOD_DURATION_SEC,
                (DEFAULT_MIN_RATE_LIMIT, DEFAULT_MAX_RATE_LIMIT),
            ),
            Initialize {
                tree_label: other_label
            }
        );
        let tx = signed_init_tx(&setup.state, &owner_key, &other_tree, init);
        setup.apply(&tx).expect("a second registry");

        let (idc_a, idc_b, idc_c) = (
            valid_field_element(0x0A),
            valid_field_element(0x0B),
            valid_field_element(0x0C),
        );
        register(&mut setup, idc_a, 100);
        for (idc, rate) in [(idc_b, 200), (idc_c, 300)] {
            let msg = with_field!(
                register_msg(&setup, idc, rate),
                Register {
                    tree_id: other_tree
                }
            );
            let tx = register_tx(&setup, msg);
            let events = setup.apply(&tx).expect("register in the second registry");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].tree_id(), other_tree);
        }
        register(&mut setup, valid_field_element(0x0D), 100);

        assert_eq!(config(&setup.state).next_index, 2);
        assert_eq!(config_of(&setup.state, &other_tree).next_index, 2);
        assert_eq!(
            membership_of(&setup.state, &other_tree, &idc_b).map(|m| m.leaf_index),
            Some(0),
            "the second registry counts its own leaves from 0"
        );
        assert_eq!(
            membership_of(&setup.state, &other_tree, &idc_c).map(|m| m.leaf_index),
            Some(1)
        );

        let ours = reader(&setup);
        assert_eq!(ours.next_index(), 2);
        assert_eq!(ours.leaf_index_of(&idc_a), Some(0));
        assert_eq!(ours.leaf_index_of(&idc_b), None);
        let theirs =
            MembershipSet::from_events(CIRCUIT_DEPTH, for_registry(&other_tree, &setup.events))
                .expect("applies");
        assert_eq!(theirs.leaf_index_of(&idc_b), Some(0));
        assert_eq!(theirs.leaf_index_of(&idc_c), Some(1));
        assert_eq!(theirs.leaf_index_of(&idc_a), None);
        assert_ne!(ours.root(), theirs.root());
    }

    // ── chain time ──────────────────────────────────────────────────────
    //
    // `now_ms` dates the membership and pins the transaction to blocks whose
    // timestamp lies in `[now_ms, now_ms + CLOCK_CLAIM_TOLERANCE_MS)`.

    /// A register read just before a block and included some blocks later
    /// carries a `now_ms` behind the including block's timestamp. That is
    /// accepted up to the tolerance, and the membership is dated by the
    /// claim — earlier than the chain's time, which only shortens the
    /// member's own window.
    #[test]
    fn a_now_ms_behind_the_block_is_accepted_up_to_the_tolerance() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        let read_at = setup.now_ms;
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        setup.now_ms = read_at + 750_000;
        setup
            .apply(&tx)
            .expect("a claim twelve minutes behind the block is accepted");
        assert_eq!(
            membership(&setup.state, &idc)
                .unwrap()
                .grace_period_start_timestamp_ms,
            read_at + ACTIVE_MS,
            "dated by the claim, not by the block"
        );

        // The window is half-open: the last admitted block is one
        // millisecond short of the tolerance.
        let idc = valid_field_element(0x43);
        let read_at = setup.now_ms;
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        setup.now_ms = read_at + CLOCK_CLAIM_TOLERANCE_MS - 1;
        setup
            .apply(&tx)
            .expect("a claim just inside the tolerance is accepted");
    }

    /// A `now_ms` ahead of the block, or further behind it than the
    /// tolerance, puts the block outside the validity window: the
    /// transaction reverts and leaves nothing behind.
    #[test]
    fn a_now_ms_outside_the_window_is_refused() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        let block = setup.now_ms;
        for (what, claim) in [
            ("1 ms ahead of the block", block + 1),
            (
                "exactly the tolerance behind",
                block - CLOCK_CLAIM_TOLERANCE_MS,
            ),
            (
                "a future that would lengthen the membership",
                block + ACTIVE_MS,
            ),
        ] {
            let msg = with_field!(register_msg(&setup, idc, 300), Register { now_ms: claim });
            let tx = register_tx(&setup, msg);
            assert_register_refused(&mut setup, &tx, &idc, what);
        }
    }

    // ====================================================================
    // Slash
    // ====================================================================

    fn registered_slashable(setup: &mut TestSetup, seed: u8) -> ([u8; 32], [u8; 32]) {
        let (secret, idc) = slashable_identity(seed);
        register(setup, idc, 300);
        assert!(membership(&setup.state, &idc).is_some());
        (secret, idc)
    }

    fn slash(
        setup: &mut TestSetup,
        secret: [u8; 32],
        idc: [u8; 32],
    ) -> Result<Vec<RlnEvent>, LeeError> {
        let tx = slash_tx(&setup.state, slash_msg(secret, idc));
        setup.apply(&tx)
    }

    #[test]
    fn test_slash_clears_the_membership_and_emits_slashed() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        let events = slash(&mut setup, secret, idc).expect("slash");
        assert_eq!(
            events,
            vec![RlnEvent::Slashed(Slashed {
                tree_id: TREE_ID,
                id_commitment: idc,
            })]
        );
        assert!(
            actor_state(&setup.state, membership_actor(&TREE_ID, &idc)).is_empty(),
            "the membership state is cleared"
        );
    }

    /// Slash is the one action that is not the holder's: an account that is
    /// not the holder signs, the holder does not, and the secret is enough.
    #[test]
    fn slash_by_a_third_party_needs_no_signature_of_the_holder() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        let (third_key, third_id) = keypair(5);
        fund_native(&mut setup.state, &third_id, DEFAULT_PAYER_BALANCE);
        assert_ne!(
            membership(&setup.state, &idc).unwrap().holder,
            *third_id.value()
        );

        let tx = slash_tx_signed_by(&setup.state, &[&third_key], slash_msg(secret, idc));
        let events = setup.apply(&tx).expect("a third party's slash");
        assert_eq!(
            events,
            vec![RlnEvent::Slashed(Slashed {
                tree_id: TREE_ID,
                id_commitment: idc,
            })]
        );
        assert!(membership(&setup.state, &idc).is_none());
        assert_eq!(config(&setup.state).total_registrations, 0);
    }

    #[test]
    fn test_slash_decrements_total_registrations() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        assert_eq!(config(&setup.state).total_registrations, 1);
        slash(&mut setup, secret, idc).expect("slash");
        assert_eq!(config(&setup.state).total_registrations, 0);
    }

    #[test]
    fn test_slash_removes_the_leaf_for_a_reader() {
        let mut setup = setup_or_skip();
        let empty_root = reader(&setup).root();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        assert_ne!(reader(&setup).root(), empty_root);
        slash(&mut setup, secret, idc).expect("slash");
        let set = reader(&setup);
        assert_eq!(
            set.root(),
            empty_root,
            "removing the only leaf returns the empty root"
        );
        assert!(set.member(&idc).unwrap().ended);
    }

    #[test]
    fn test_slash_keeps_the_next_index() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        slash(&mut setup, secret, idc).expect("slash");
        assert_eq!(
            config(&setup.state).next_index,
            1,
            "indices are never reused"
        );
    }

    #[test]
    fn test_slash_invalid_secret_fails() {
        let mut setup = setup_or_skip();
        let (_, idc) = registered_slashable(&mut setup, 0x42);
        let (wrong_secret, _) = slashable_identity(0x99);
        let events_before = setup.events.len();
        assert!(slash(&mut setup, wrong_secret, idc).is_err());
        assert!(membership(&setup.state, &idc).is_some());
        assert_eq!(setup.events.len(), events_before, "no event");
    }

    #[test]
    fn test_slash_double_slash_fails() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        slash(&mut setup, secret, idc).expect("first slash");
        assert!(
            slash(&mut setup, secret, idc).is_err(),
            "double slash must fail"
        );
        assert_eq!(setup.events.len(), 2, "one Registered, one Slashed");
    }

    /// Slashing clears the membership state, so the init guard no longer
    /// stands in the way: the commitment can register again, at a new leaf.
    #[test]
    fn a_slashed_commitment_can_register_again() {
        let mut setup = setup_or_skip();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        slash(&mut setup, secret, idc).expect("slash");

        register(&mut setup, idc, 300);
        assert_eq!(
            leaf_index_of(&setup.state, &idc),
            Some(1),
            "the old leaf index is never reused"
        );
        assert_eq!(config(&setup.state).next_index, 2);
        assert_eq!(config(&setup.state).total_registrations, 1);
        let set = reader(&setup);
        assert_eq!(set.leaf_index_of(&idc), Some(1));
        assert_eq!(
            set.root(),
            dense_root(&[Fr::from(0u64), rate_commitment_fr(&idc, 300)]),
            "the old leaf stays empty"
        );
    }

    /// A slash or an erase uncounts the member and never rewinds
    /// `next_index`: every later registration takes a fresh leaf, whoever
    /// registers.
    #[test]
    fn leaf_indices_are_never_reused_after_a_slash_or_erase() {
        let mut setup = setup_or_skip();
        let (secret_a, idc_a) = slashable_identity(0x41);
        let idc_b = valid_field_element(0x0B);
        register(&mut setup, idc_a, 100);
        register(&mut setup, idc_b, 100);
        slash(&mut setup, secret_a, idc_a).expect("slash A");
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        let tx = erase_tx(&setup.state, &[&setup.payer_key], erase_msg(&setup, idc_b));
        setup.apply(&tx).expect("erase B");
        assert_eq!(config(&setup.state).total_registrations, 0);
        assert_eq!(config(&setup.state).next_index, 2);

        for (n, idc) in [idc_a, idc_b, valid_field_element(0x0C)]
            .into_iter()
            .enumerate()
        {
            register(&mut setup, idc, 100);
            assert_eq!(leaf_index_of(&setup.state, &idc), Some(2 + n as u64));
        }
        let assigned: Vec<u64> = setup
            .events
            .iter()
            .filter_map(|e| match e {
                RlnEvent::Registered(r) => Some(r.leaf_index),
                RlnEvent::Extended(_) | RlnEvent::Slashed(_) | RlnEvent::Erased(_) => None,
            })
            .collect();
        assert_eq!(assigned, vec![0, 1, 2, 3, 4]);
        reader(&setup);
    }

    // ====================================================================
    // Rate-limit accounting
    // ====================================================================

    #[test]
    fn test_total_rate_limit_cap_enforced() {
        let mut setup = setup_with(
            500,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
        )
        .expect("setup");
        register(&mut setup, valid_field_element(0x01), 300);

        let idc = valid_field_element(0x02);
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        assert_exit(
            setup.apply(&tx),
            EXIT_RATE_LIMIT_FULL,
            "a registration past max_total_rate_limit",
        );
        assert_eq!(config(&setup.state).current_total_rate_limit, 300);
        assert_eq!(config(&setup.state).next_index, 1);
    }

    /// The bounds are the registry's own: a 20..=100 registry on the same
    /// program as a 100..=600 one admits 20 and refuses 101.
    #[test]
    fn test_rate_limit_bounds_are_per_registry_config() {
        let Some(mut setup) = setup_with_bounds(20, 100) else {
            setup_or_skip();
            unreachable!()
        };
        assert_eq!(config(&setup.state).min_rate_limit, 20);
        assert_eq!(config(&setup.state).max_rate_limit, 100);
        register(&mut setup, valid_field_element(0x01), 20);
        register(&mut setup, valid_field_element(0x02), 100);
        assert_eq!(config(&setup.state).current_total_rate_limit, 120);

        for (seed, rate) in [(0x03, 19), (0x04, 101)] {
            let tx = register_tx(
                &setup,
                register_msg(&setup, valid_field_element(seed), rate),
            );
            assert!(
                setup.apply(&tx).is_err(),
                "a registration at {rate} outside 20..=100 must fail"
            );
        }
        assert_eq!(config(&setup.state).current_total_rate_limit, 120);
        assert_eq!(config(&setup.state).total_registrations, 2);
    }

    #[test]
    fn test_current_total_rate_limit_tracking() {
        let mut setup = setup_or_skip();
        assert_eq!(config(&setup.state).current_total_rate_limit, 0);
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        assert_eq!(config(&setup.state).current_total_rate_limit, 300);
        slash(&mut setup, secret, idc).expect("slash");
        assert_eq!(config(&setup.state).current_total_rate_limit, 0);
    }

    // ====================================================================
    // Native payment
    // ====================================================================
    //
    // The price moves by a message to the payer's native actor, which refuses
    // an unauthorized sender and an insufficient balance, and credits the
    // config's treasury asynchronously — in the same transaction only when
    // the treasury's native actor is declared.

    #[test]
    fn register_debits_payer_and_credits_treasury_natively() {
        let mut setup = setup_or_skip();
        let price = 300 * PRICE_PER_UNIT;
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            DEFAULT_PAYER_BALANCE
        );
        assert_eq!(native_balance(&setup.state, &setup.treasury_id), 0);

        register(&mut setup, valid_field_element(0x42), 300);

        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            DEFAULT_PAYER_BALANCE - price
        );
        assert_eq!(native_balance(&setup.state, &setup.treasury_id), price);
    }

    /// SECURITY (payment routing): the price goes to the treasury the config
    /// stores, whatever the transaction declares. Declaring someone else's
    /// native actor in its place leaves the real credit undeliverable, and
    /// the transaction fails without moving anything.
    #[test]
    fn register_fails_when_the_configured_treasury_is_not_declared() {
        let mut setup = setup_or_skip();
        let (_, attacker_treasury) = keypair(9);
        assert_ne!(attacker_treasury, setup.treasury_id);
        fund_native(&mut setup.state, &attacker_treasury, 1);

        let idc = valid_field_element(0x42);
        let tx = register_tx_to(
            &setup.state,
            &setup.payer_key,
            &attacker_treasury,
            register_msg(&setup, idc, 300),
        );
        let result = setup.apply(&tx);
        assert!(
            result.is_err(),
            "a transaction not declaring the treasury must be refused; got {result:?}"
        );
        assert_eq!(native_balance(&setup.state, &attacker_treasury), 1);
        assert_eq!(native_balance(&setup.state, &setup.treasury_id), 0);
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            DEFAULT_PAYER_BALANCE
        );
        assert!(membership(&setup.state, &idc).is_none());
    }

    /// The treasury must exist on chain (or be a signer, or carry evidence)
    /// to be declared: `run_setup` seeds it for that reason.
    #[test]
    fn register_fails_when_the_treasury_has_never_existed() {
        let (_, treasury_id) = keypair(1);
        let (payer_key, payer_id) = keypair(2);
        let mut state = state_with_program().expect("the program should load");
        fund_native(&mut state, &payer_id, DEFAULT_PAYER_BALANCE);
        let mut setup = TestSetup {
            state,
            treasury_id,
            payer_id,
            payer_key,
            now_ms: GENESIS_TIMESTAMP_MS,
            events: Vec::new(),
        };
        let tx = init_config_tx(
            &setup.state,
            &treasury_id,
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SEC,
            DEFAULT_GRACE_PERIOD_DURATION_SEC,
            (DEFAULT_MIN_RATE_LIMIT, DEFAULT_MAX_RATE_LIMIT),
        );
        setup.apply(&tx).expect("Initialize");

        let idc = valid_field_element(0x42);
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        assert_register_refused(&mut setup, &tx, &idc, "an unadmitted treasury");
    }

    /// The payer is named but does not sign: it would be debited, and made
    /// the holder of a membership it never asked for. The program refuses.
    #[test]
    fn register_rejects_an_unauthorized_payer() {
        let mut setup = setup_or_skip();
        let (other_key, other_id) = keypair(7);
        fund_native(&mut setup.state, &other_id, DEFAULT_PAYER_BALANCE);

        // `other` signs, but the message names `setup.payer`.
        let idc = valid_field_element(0x42);
        let tx = register_tx_to(
            &setup.state,
            &other_key,
            &setup.treasury_id,
            register_msg(&setup, idc, 300),
        );
        assert!(
            setup.apply(&tx).is_err(),
            "a payer that did not sign must be neither debited nor made a holder"
        );
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            DEFAULT_PAYER_BALANCE
        );
        assert_eq!(
            native_balance(&setup.state, &other_id),
            DEFAULT_PAYER_BALANCE
        );
        assert!(membership(&setup.state, &idc).is_none());
    }

    /// One unit short of the price is refused; exactly the price is accepted.
    #[test]
    fn register_rejects_an_underfunded_payer() {
        let mut setup = setup_or_skip();
        let price = 300 * PRICE_PER_UNIT;
        let payer_id = setup.payer_id;
        fund_native(&mut setup.state, &payer_id, price - 1);

        let idc = valid_field_element(0x42);
        let tx = register_tx(&setup, register_msg(&setup, idc, 300));
        assert!(setup.apply(&tx).is_err(), "one unit short must be refused");
        assert_eq!(native_balance(&setup.state, &payer_id), price - 1);
        assert!(membership(&setup.state, &idc).is_none());

        fund_native(&mut setup.state, &payer_id, price);
        register(&mut setup, idc, 300);
        assert_eq!(
            native_balance(&setup.state, &payer_id),
            0,
            "exactly the price empties the payer"
        );
    }

    /// Across every account a register touches, native balance is moved,
    /// never minted or burnt.
    #[test]
    fn register_conserves_total_balance() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        let accounts: Vec<AccountId> = [
            config_actor(&TREE_ID),
            Actor::native_balance(setup.payer_id),
            Actor::native_balance(setup.treasury_id),
            membership_actor(&TREE_ID, &idc),
        ]
        .iter()
        .map(|a| a.account_id)
        .collect();
        let total = |state: &V03State| -> u128 {
            accounts.iter().map(|id| native_balance(state, id)).sum()
        };

        let before = total(&setup.state);
        register(&mut setup, idc, 300);
        assert_eq!(total(&setup.state), before);
        assert!(
            native_balance(&setup.state, &setup.treasury_id) > 0,
            "the transfer happened"
        );
    }

    // ====================================================================
    // Gas
    // ====================================================================

    /// The error a transaction fails with, and what the sequencer charges for
    /// it under a `MAX_GAS_EXEC` declaration.
    fn failure_and_charge(setup: &TestSetup, tx: &PublicTransaction) -> (LeeError, u64) {
        let err = nssa::ValidatedStateDiff::from_public_transaction_with_cycle_budget(
            tx,
            &setup.state,
            1,
            setup.now_ms,
            MAX_GAS_EXEC,
        )
        .err()
        .expect("the transaction should fail");
        let (charge, settled) = nssa::ValidatedStateDiff::from_public_transaction_metered(
            tx,
            &setup.state,
            1,
            setup.now_ms,
            MAX_GAS_EXEC,
        );
        assert!(
            settled.is_ok(),
            "a chargeable failure settles as nonce bumps, got {:?}",
            settled.err()
        );
        assert!(
            charge.revert.is_some(),
            "a chargeable failure is marked reverted"
        );
        (err, charge.cycles)
    }

    /// A view that went stale because the chain moved (here: the member
    /// registered meanwhile) halts the guest with an exit code, and is
    /// charged the cycles that ran — the config session and the membership
    /// session — not the declared gas. A malformed message still panics and
    /// pays the full budget.
    #[test]
    fn a_stale_view_is_charged_measured_cycles() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        register(&mut setup, idc, 100);

        let duplicate = register_tx(&setup, register_msg(&setup, idc, 100));
        let (err, charged) = failure_and_charge(&setup, &duplicate);
        println!(
            "duplicate registration: {err:?} ({}), charged {charged} cycles ({:.1}% of MAX_GAS_EXEC)",
            exit_code_name(u32::from(EXIT_MEMBERSHIP_EXISTS)).unwrap(),
            charged as f64 / MAX_GAS_EXEC as f64 * 100.0
        );
        assert!(
            matches!(err, LeeError::ProgramExitedWithCode { code, .. } if code == u32::from(EXIT_MEMBERSHIP_EXISTS)),
            "got {err:?}"
        );
        assert!(
            charged < 1_200_000,
            "a stale view must not pay the ceiling: {charged}"
        );

        let malformed = register_tx(
            &setup,
            register_msg(
                &setup,
                valid_field_element(0x43),
                DEFAULT_MAX_RATE_LIMIT + 1,
            ),
        );
        let (err, charged) = failure_and_charge(&setup, &malformed);
        assert!(
            matches!(err, LeeError::ProgramExecutionFailed(_)),
            "got {err:?}"
        );
        assert_eq!(
            charged, MAX_GAS_EXEC,
            "a malformed message still pays the full budget"
        );
    }

    /// Each membership transaction — every session it runs, summed — against
    /// the ceiling that rejects it (`fee_core::market::MAX_GAS_EXEC`, one gas
    /// per cycle). With no tree to update, the only Poseidon left is a
    /// slash's hash of the identity secret. Printed for the record.
    #[test]
    fn membership_transactions_fit_the_gas_ceiling() {
        let mut setup = setup_or_skip();
        let (secret, idc) = slashable_identity(0x42);
        let register_cost =
            whole_tx_cycles(&setup, &register_tx(&setup, register_msg(&setup, idc, 100)));
        register(&mut setup, idc, 100);

        let slash_cost = whole_tx_cycles(&setup, &slash_tx(&setup.state, slash_msg(secret, idc)));
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let extend_cost = whole_tx_cycles(
            &setup,
            &extend_tx(
                &setup,
                &setup.payer_key,
                extend_msg(&setup, &setup.payer_id, idc),
            ),
        );
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        let erase_cost = whole_tx_cycles(
            &setup,
            &erase_tx(&setup.state, &[&setup.payer_key], erase_msg(&setup, idc)),
        );
        for (what, used) in [
            ("register", register_cost),
            ("slash", slash_cost),
            ("extend", extend_cost),
            ("erase", erase_cost),
        ] {
            println!(
                "{what} transaction: {used} cycles ({:.1}% of MAX_GAS_EXEC)",
                used as f64 / MAX_GAS_EXEC as f64 * 100.0
            );
            assert!(used <= MAX_GAS_EXEC, "{what} costs {used} cycles");
        }
        assert!(
            register_cost < slash_cost,
            "a register hashes nothing; a slash hashes the identity secret"
        );
    }

    // ====================================================================
    // RLN proofs against the reader's tree
    // ====================================================================

    fn recompute_root(proof: &MerkleProof) -> [u8; 32] {
        let mut current = bytes_le_to_fr(&proof.leaf).expect("valid leaf");
        for (sibling, &right) in proof.path_elements.iter().zip(&proof.path_indices) {
            let sibling = bytes_le_to_fr(sibling).expect("valid sibling");
            current = if right == 0 {
                Hasher::<PoseidonHash>::hash_pair(current, sibling)
            } else {
                Hasher::<PoseidonHash>::hash_pair(sibling, current)
            };
        }
        fr_to_bytes_le(&current)
    }

    fn external_nullifier(epoch: &[u8]) -> Fr {
        Hasher::<PoseidonHash>::hash_pair(
            hash_to_field_le(epoch),
            hash_to_field_le(b"lssa-rln-test"),
        )
    }

    #[test]
    fn test_merkle_proof_from_the_reader() {
        let mut setup = setup_or_skip();
        let idc = valid_field_element(0x42);
        register(&mut setup, idc, 300);

        let proof = reader(&setup).proof(0);
        assert_eq!(proof.path_elements.len(), CIRCUIT_DEPTH);
        assert_eq!(proof.path_indices.len(), CIRCUIT_DEPTH);
        assert_eq!(proof.leaf, registration_leaf(&idc, 300));
        assert_eq!(
            recompute_root(&proof),
            proof.root,
            "the proof reproduces the reader's root"
        );
        assert_eq!(proof.root, dense_root(&[rate_commitment_fr(&idc, 300)]));
    }

    fn prove_and_verify(setup: &TestSetup, keys: &IdentityKeys, rate_limit: u64) {
        let set = reader(setup);
        let idc = fr_to_bytes_le(&keys.id_commitment());
        let leaf_index = set.leaf_index_of(&idc).expect("registered");
        assert_eq!(Some(leaf_index), leaf_index_of(&setup.state, &idc));
        let proof = set.proof(leaf_index);
        assert_eq!(proof.leaf, registration_leaf(&idc, rate_limit));
        let (merkle_proof, root) = proof_to_circuit(&proof);
        let x = hash_to_field_le(b"Hello, RLN!");
        let witness = RLNWitnessInput::new_single()
            .identity_secret(keys.identity_secret())
            .user_message_limit(Fr::from(rate_limit))
            .merkle_proof(merkle_proof)
            .x(x)
            .external_nullifier(external_nullifier(b"test-epoch"))
            .message_id(Fr::from(0u64))
            .build()
            .expect("witness");
        let rln = crate::proof_circuit::engine();
        let (rln_proof, values) = rln.generate_proof(&witness).expect("proof");
        assert_eq!(values.root(), root, "proof root is the reader's root");
        assert!(
            rln.verify_with_roots(&rln_proof, &values, &x, &[root])
                .expect("verify"),
            "RLN proof must verify against the reader's root"
        );
    }

    #[test]
    fn test_rln_proof_generation_and_verification() {
        let mut setup = setup_or_skip();
        let keys = IdentityKeys::generate_seeded::<PoseidonHash, ChaCha20Rng>(&[0x42; 32]);
        register(&mut setup, fr_to_bytes_le(&keys.id_commitment()), 300);
        prove_and_verify(&setup, &keys, 300);
    }

    #[test]
    fn test_rln_proof_with_multiple_registrations() {
        let mut setup = setup_or_skip();
        let keys: Vec<IdentityKeys> = (1u8..=3)
            .map(|s| IdentityKeys::generate_seeded::<PoseidonHash, ChaCha20Rng>(&[s; 32]))
            .collect();
        for k in &keys {
            register(&mut setup, fr_to_bytes_le(&k.id_commitment()), 100);
        }
        prove_and_verify(&setup, &keys[1], 100);
    }

    #[test]
    fn test_rln_proof_invalid_after_slash() {
        let mut setup = setup_or_skip();
        let empty_root = reader(&setup).root();
        let (secret, idc) = registered_slashable(&mut setup, 0x42);
        let root_registered = reader(&setup).root();

        slash(&mut setup, secret, idc).expect("slash");

        let proof = reader(&setup).proof(0);
        assert_ne!(proof.root, root_registered, "the root moved");
        assert_ne!(proof.leaf, registration_leaf(&idc, 300), "the leaf is gone");
        assert_eq!(proof.root, empty_root, "back to the empty root");
    }

    #[test]
    fn test_rln_double_message_detection() {
        let mut setup = setup_or_skip();
        let keys = IdentityKeys::generate_seeded::<PoseidonHash, ChaCha20Rng>(&[0x99; 32]);
        register(&mut setup, fr_to_bytes_le(&keys.id_commitment()), 300);

        let (merkle_proof, root) = proof_to_circuit(&reader(&setup).proof(0));
        let rln = crate::proof_circuit::engine();
        let prove = |msg: &[u8]| {
            let x = hash_to_field_le(msg);
            let witness = RLNWitnessInput::new_single()
                .identity_secret(keys.identity_secret())
                .user_message_limit(Fr::from(300u64))
                .merkle_proof(merkle_proof.clone())
                .x(x)
                .external_nullifier(external_nullifier(b"epoch-1"))
                .message_id(Fr::from(0u64))
                .build()
                .expect("witness");
            let (p, v) = rln.generate_proof(&witness).expect("proof");
            assert!(rln.verify_with_roots(&p, &v, &x, &[root]).expect("verify"));
            v
        };
        let v1 = prove(b"First message");
        let v2 = prove(b"Second message");
        // Same identity + epoch + message_id → same nullifier: the double
        // signal is detectable.
        assert_eq!(
            v1.nullifier().expect("single"),
            v2.nullifier().expect("single")
        );
    }

    /// The whole lifecycle through the chain, then through a reader: the
    /// changes it derives from the emitted events and the root it ends at
    /// match a tree built independently from what should be in it.
    #[test]
    fn a_reader_derives_the_lifecycle_from_the_chains_events() {
        let mut setup = setup_or_skip();
        let (secret_a, idc_a) = slashable_identity(0x41);
        let idc_b = valid_field_element(0x0B);
        let idc_c = valid_field_element(0x0C);
        register(&mut setup, idc_a, 100);
        register(&mut setup, idc_b, 200);
        slash(&mut setup, secret_a, idc_a).expect("slash A");

        // B renews in its grace period; C registers later.
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let tx = extend_tx(
            &setup,
            &setup.payer_key,
            extend_msg(&setup, &setup.payer_id, idc_b),
        );
        setup.apply(&tx).expect("extend B");
        register(&mut setup, idc_c, 300);

        let mut set = MembershipSet::new(CIRCUIT_DEPTH);
        let changes: Vec<Option<Change>> = setup
            .events
            .iter()
            .map(|e| set.apply(e).expect("applies"))
            .collect();
        assert_eq!(
            changes,
            vec![
                Some(Change::Insert {
                    leaf_index: 0,
                    rate_commitment: registration_leaf(&idc_a, 100)
                }),
                Some(Change::Insert {
                    leaf_index: 1,
                    rate_commitment: registration_leaf(&idc_b, 200)
                }),
                Some(Change::Remove { leaf_index: 0 }),
                None,
                Some(Change::Insert {
                    leaf_index: 2,
                    rate_commitment: registration_leaf(&idc_c, 300)
                }),
            ]
        );
        assert_eq!(
            set.root(),
            dense_root(&[
                Fr::from(0u64),
                rate_commitment_fr(&idc_b, 200),
                rate_commitment_fr(&idc_c, 300)
            ])
        );
        for idc in [idc_b, idc_c] {
            let on_chain = membership(&setup.state, &idc).unwrap();
            let read = set.member(&idc).unwrap();
            assert_eq!(read.expiry_timestamp_ms, on_chain.expiry_timestamp_ms());
            assert_eq!(read.leaf_index, on_chain.leaf_index);
        }

        // C's original expiry passes; B's extended one has not.
        let c_expiry = membership(&setup.state, &idc_c)
            .unwrap()
            .expiry_timestamp_ms();
        let b_expiry = membership(&setup.state, &idc_b)
            .unwrap()
            .expiry_timestamp_ms();
        assert!(c_expiry < b_expiry);
        assert_eq!(set.expire(c_expiry), vec![Change::Remove { leaf_index: 2 }]);
        assert_eq!(
            set.root(),
            dense_root(&[Fr::from(0u64), rate_commitment_fr(&idc_b, 200)])
        );

        // Erasing C on chain changes nothing more for the reader.
        setup.now_ms = c_expiry + 1;
        let tx = erase_tx(&setup.state, &[&setup.payer_key], erase_msg(&setup, idc_c));
        let events = setup.apply(&tx).expect("erase C");
        assert_eq!(
            events,
            vec![RlnEvent::Erased(Erased {
                tree_id: TREE_ID,
                id_commitment: idc_c,
            })]
        );
        assert_eq!(set.apply(&events[0]).unwrap(), None);
        assert!(set.member(&idc_c).unwrap().ended);
    }

    // ====================================================================
    // Expiration
    // ====================================================================

    const EXP_RATE_LIMIT: u64 = 300;

    fn extend(setup: &mut TestSetup, idc: [u8; 32]) -> Result<Vec<RlnEvent>, LeeError> {
        let msg = extend_msg(setup, &setup.payer_id, idc);
        let tx = extend_tx(setup, &setup.payer_key, msg);
        setup.apply(&tx)
    }

    fn erase(setup: &mut TestSetup, idc: [u8; 32]) -> Result<Vec<RlnEvent>, LeeError> {
        let tx = erase_tx(&setup.state, &[&setup.payer_key], erase_msg(setup, idc));
        setup.apply(&tx)
    }

    /// Registered at `GENESIS_TIMESTAMP_MS`.
    fn registered_at_genesis(seed: u8) -> (TestSetup, [u8; 32]) {
        let mut setup = setup_or_skip();
        setup.now_ms = GENESIS_TIMESTAMP_MS;
        let idc = valid_field_element(seed);
        register(&mut setup, idc, EXP_RATE_LIMIT);
        (setup, idc)
    }

    #[test]
    fn test_register_snapshots_grace_period_start() {
        let mut setup = setup_or_skip();
        let at = GENESIS_TIMESTAMP_MS + 500;
        setup.now_ms = at;
        let idc = valid_field_element(0xA1);
        register(&mut setup, idc, EXP_RATE_LIMIT);

        let m = membership(&setup.state, &idc).unwrap();
        assert_eq!(m.grace_period_start_timestamp_ms, at + ACTIVE_MS);
        assert_eq!(m.active_duration_sec, DEFAULT_ACTIVE_DURATION_SEC);
        assert_eq!(
            m.grace_period_duration_sec,
            DEFAULT_GRACE_PERIOD_DURATION_SEC
        );
    }

    /// The production defaults over a realistic timeline: guards the bug that
    /// turned a 30-day membership into a 43-minute one.
    #[test]
    fn test_production_durations_span_real_days_of_chain_time() {
        use crate::rln::client::{
            DEFAULT_ACTIVE_DURATION_SECS, DEFAULT_GRACE_PERIOD_DURATION_SECS,
        };
        const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

        let mut setup = setup_with(
            DEFAULT_MAX_TOTAL_RATE_LIMIT,
            DEFAULT_ACTIVE_DURATION_SECS,
            DEFAULT_GRACE_PERIOD_DURATION_SECS,
        )
        .expect("setup");
        let t0 = GENESIS_TIMESTAMP_MS;
        setup.now_ms = t0;
        let idc = valid_field_element(0xB1);
        register(&mut setup, idc, EXP_RATE_LIMIT);
        assert_eq!(
            membership(&setup.state, &idc)
                .unwrap()
                .grace_period_start_timestamp_ms,
            t0 + 30 * DAY_MS
        );

        setup.now_ms = t0 + 29 * DAY_MS;
        assert!(extend(&mut setup, idc).is_err(), "still active on day 29");

        setup.now_ms = t0 + 31 * DAY_MS;
        extend(&mut setup, idc).expect("in grace on day 31");
        assert_eq!(
            membership(&setup.state, &idc)
                .unwrap()
                .grace_period_start_timestamp_ms,
            t0 + (30 + 7 + 30) * DAY_MS,
            "extend adds one grace + one active period"
        );

        setup.now_ms = t0 + 75 * DAY_MS;
        erase(&mut setup, idc).expect("expired by day 75");
        assert!(membership(&setup.state, &idc).is_none());
    }

    #[test]
    fn test_extend_succeeds_in_grace_period_and_emits_the_new_expiry() {
        let (mut setup, idc) = registered_at_genesis(0xA2);
        let grace_start = GENESIS_TIMESTAMP_MS + ACTIVE_MS;
        setup.now_ms = grace_start + GRACE_MS / 2;
        let events = extend(&mut setup, idc).expect("extend during grace");
        let m = membership(&setup.state, &idc).unwrap();
        assert_eq!(
            m.grace_period_start_timestamp_ms,
            grace_start + GRACE_MS + ACTIVE_MS
        );
        assert_eq!(
            events,
            vec![RlnEvent::Extended(Extended {
                tree_id: TREE_ID,
                id_commitment: idc,
                expiry_timestamp_ms: grace_start + GRACE_MS + ACTIVE_MS + GRACE_MS,
            })]
        );
        assert_eq!(
            reader(&setup).member(&idc).unwrap().expiry_timestamp_ms,
            m.expiry_timestamp_ms()
        );
        assert_eq!(m.leaf_index, 0, "a renewal keeps the leaf");
    }

    #[test]
    fn test_extend_fails_when_still_active() {
        let (mut setup, idc) = registered_at_genesis(0xA3);
        setup.now_ms = GENESIS_TIMESTAMP_MS + 10;
        assert!(extend(&mut setup, idc).is_err());
        assert_eq!(setup.events.len(), 1, "only the registration emitted");
    }

    #[test]
    fn test_extend_fails_when_expired() {
        let (mut setup, idc) = registered_at_genesis(0xA4);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        assert!(extend(&mut setup, idc).is_err());
    }

    /// SECURITY (rate-limit pinning): renewal is the holder's and it is
    /// priced. The holder pays the registration price again, so keeping a
    /// membership alive is never free.
    #[test]
    fn extend_by_the_holder_is_charged_the_registration_price() {
        let (mut setup, idc) = registered_at_genesis(0xA5);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;

        let treasury_before = native_balance(&setup.state, &setup.treasury_id);
        let holder_before = native_balance(&setup.state, &setup.payer_id);
        extend(&mut setup, idc).expect("the holder renews");

        let price = u128::from(EXP_RATE_LIMIT) * PRICE_PER_UNIT;
        assert!(price > 0, "a zero-priced renewal would restore the grief");
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            holder_before - price
        );
        assert_eq!(
            native_balance(&setup.state, &setup.treasury_id) - treasury_before,
            price
        );
    }

    /// SECURITY (renewal is the holder's): an account that is not the holder
    /// signs, names itself the payer and can afford the price. The program
    /// refuses: nobody but the holder decides how long a membership lives.
    #[test]
    fn extend_by_an_account_that_is_not_the_holder_is_refused() {
        let (mut setup, idc) = registered_at_genesis(0xA5);
        let (third_key, third_id) = keypair(5);
        fund_native(&mut setup.state, &third_id, DEFAULT_PAYER_BALANCE);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let before = membership(&setup.state, &idc).unwrap();
        assert_eq!(before.holder, *setup.payer_id.value());
        let treasury_before = native_balance(&setup.state, &setup.treasury_id);
        let events_before = setup.events.len();

        let msg = extend_msg(&setup, &third_id, idc);
        let tx = extend_tx(&setup, &third_key, msg);
        let result = setup.apply(&tx);
        assert!(
            matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
            "a renewal paid by another account must fail in the guest, got {result:?}"
        );
        assert_eq!(membership(&setup.state, &idc), Some(before), "not renewed");
        assert_eq!(
            native_balance(&setup.state, &third_id),
            DEFAULT_PAYER_BALANCE
        );
        assert_eq!(
            native_balance(&setup.state, &setup.treasury_id),
            treasury_before
        );
        assert_eq!(setup.events.len(), events_before, "no event");
    }

    /// SECURITY (renewal is the holder's): naming the holder as the payer is
    /// not enough, the holder must have signed. The grant over its native
    /// balance exists only if it did, and without it the program refuses: a
    /// renewal signed by another account moves nothing.
    #[test]
    fn extend_rejects_an_unauthorized_payer() {
        let (mut setup, idc) = registered_at_genesis(0xA8);
        let (other_key, other_id) = keypair(7);
        fund_native(&mut setup.state, &other_id, DEFAULT_PAYER_BALANCE);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let before = membership(&setup.state, &idc)
            .unwrap()
            .grace_period_start_timestamp_ms;

        // `other` signs; the message names `setup.payer`.
        let msg = extend_msg(&setup, &setup.payer_id, idc);
        let tx = extend_tx(&setup, &other_key, msg);
        assert!(
            setup.apply(&tx).is_err(),
            "a payer that did not sign must not be debited for a renewal"
        );
        assert_eq!(
            native_balance(&setup.state, &setup.payer_id),
            DEFAULT_PAYER_BALANCE - u128::from(EXP_RATE_LIMIT) * PRICE_PER_UNIT
        );
        assert_eq!(
            native_balance(&setup.state, &other_id),
            DEFAULT_PAYER_BALANCE
        );
        assert_eq!(
            membership(&setup.state, &idc)
                .unwrap()
                .grace_period_start_timestamp_ms,
            before,
            "not renewed"
        );
    }

    #[test]
    fn test_extend_fails_when_payer_cannot_cover_the_price() {
        let (mut setup, idc) = registered_at_genesis(0xA7);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let payer = setup.payer_id;
        fund_native(&mut setup.state, &payer, 0);
        assert!(
            extend(&mut setup, idc).is_err(),
            "an unfunded renewal must fail"
        );
    }

    /// A renewal dated ahead of the block is outside its validity window.
    #[test]
    fn extend_rejects_a_now_ms_ahead_of_chain_time() {
        let (mut setup, idc) = registered_at_genesis(0xA9);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let before = membership(&setup.state, &idc)
            .unwrap()
            .grace_period_start_timestamp_ms;
        let payer_before = native_balance(&setup.state, &setup.payer_id);

        let msg = with_field!(
            extend_msg(&setup, &setup.payer_id, idc),
            Extend {
                now_ms: GENESIS_TIMESTAMP_MS + ACTIVE_MS + 2
            }
        );
        let tx = extend_tx(&setup, &setup.payer_key, msg);
        assert!(
            setup.apply(&tx).is_err(),
            "extend with a now_ms ahead of the block must fail"
        );
        assert_eq!(
            membership(&setup.state, &idc)
                .unwrap()
                .grace_period_start_timestamp_ms,
            before
        );
        assert_eq!(native_balance(&setup.state, &setup.payer_id), payer_before);
    }

    #[test]
    fn test_erase_succeeds_when_expired_and_emits_erased() {
        let (mut setup, idc) = registered_at_genesis(0xA6);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        let events = erase(&mut setup, idc).expect("erase of an expired membership");
        assert!(membership(&setup.state, &idc).is_none());
        assert_eq!(
            events,
            vec![RlnEvent::Erased(Erased {
                tree_id: TREE_ID,
                id_commitment: idc,
            })]
        );
        // A reader that never expired the leaf removes it on the event.
        let set = reader(&setup);
        assert!(!set.member(&idc).unwrap().live);
        assert_eq!(set.root(), dense_root(&[]));
    }

    /// SECURITY (erasing is the holder's): an expired membership is still
    /// its holder's to close. An Erase signed by another account, or by
    /// nobody, is refused and changes nothing; the holder's then succeeds.
    #[test]
    fn erase_by_an_account_that_is_not_the_holder_is_refused() {
        let (mut setup, idc) = registered_at_genesis(0xAB);
        let (other_key, other_id) = keypair(7);
        fund_native(&mut setup.state, &other_id, DEFAULT_PAYER_BALANCE);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        let before = membership(&setup.state, &idc);
        assert_eq!(
            before.as_ref().map(|m| m.holder),
            Some(*setup.payer_id.value())
        );
        let config_before = config_bytes(&setup.state);
        let events_before = setup.events.len();

        let cases: [(&str, Vec<&TestSigner>); 2] =
            [("another account", vec![&other_key]), ("nobody", vec![])];
        for (what, signers) in cases {
            let tx = erase_tx(&setup.state, &signers, erase_msg(&setup, idc));
            let result = setup.apply(&tx);
            assert!(
                matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
                "an Erase signed by {what} must fail in the guest, got {result:?}"
            );
            assert_eq!(membership(&setup.state, &idc), before, "{what}: not erased");
            assert_eq!(
                config_bytes(&setup.state),
                config_before,
                "{what}: config untouched"
            );
        }
        assert_eq!(setup.events.len(), events_before, "no event");

        erase(&mut setup, idc).expect("the holder's erase");
        assert!(membership(&setup.state, &idc).is_none());
    }

    #[test]
    fn test_erase_fails_when_active() {
        let (mut setup, idc) = registered_at_genesis(0xA7);
        setup.now_ms = GENESIS_TIMESTAMP_MS + 1;
        assert!(erase(&mut setup, idc).is_err());
    }

    #[test]
    fn test_erase_fails_in_grace_period() {
        let (mut setup, idc) = registered_at_genesis(0xA8);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        assert!(erase(&mut setup, idc).is_err());
    }

    #[test]
    fn test_erase_decrements_total_rate_limit() {
        let (mut setup, idc) = registered_at_genesis(0xAA);
        assert_eq!(
            config(&setup.state).current_total_rate_limit,
            EXP_RATE_LIMIT
        );
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        erase(&mut setup, idc).expect("erase");
        assert_eq!(config(&setup.state).current_total_rate_limit, 0);
        assert_eq!(config(&setup.state).next_index, 1);
    }

    /// Erase clears the membership state, so the commitment can register
    /// again, at a new leaf.
    #[test]
    fn an_erased_commitment_can_register_again() {
        let (mut setup, idc) = registered_at_genesis(0xAC);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        erase(&mut setup, idc).expect("erase");

        register(&mut setup, idc, EXP_RATE_LIMIT);
        assert!(membership(&setup.state, &idc).is_some(), "re-registered");
        assert_eq!(leaf_index_of(&setup.state, &idc), Some(1));
        assert_eq!(
            config(&setup.state).current_total_rate_limit,
            EXP_RATE_LIMIT
        );
        assert_eq!(reader(&setup).leaf_index_of(&idc), Some(1));
    }
}
