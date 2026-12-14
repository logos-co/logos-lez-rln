//! Guest cycle-count measurement harness.
//!
//! A public transaction runs one zkVM session per message delivered to a
//! guest actor, and its gas (`fee_core::market::MAX_GAS_EXEC = 10M`, one gas
//! per cycle) is the SUM over every session of every program the message
//! tree reaches. This harness replays the membership transactions —
//! `Register`, `Slash` (the one that hashes: the identity secret), `Extend`
//! and `Erase` — one session at a time, framing each delivery with
//! `Program::write_receive_input` exactly as lee does, and prints every
//! session's cycles next to the whole-transaction count lee's own metering
//! reports for the same transaction.
//!
//! The same framing delivers what the in-process chain cannot be made to
//! send: an entry message from another program's actor (a chained call),
//! which the guest must refuse (`a_chained_entry_message_is_refused`).
//!
//! Run:
//! ```bash
//! RISC0_DEV_MODE=1 cargo test --release --features rc5-state-tests \
//!   cycle_harness -- --nocapture
//! ```
//! `execute()` never proves, so dev mode is optional. The `.bin` must be
//! staged (see `lez-rln/CLAUDE.md`); if it is absent the tests fail.

#[cfg(all(test, feature = "rc5-state-tests"))]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use nssa::{
        AccountId, Actor, ActorState, Authority, PublicTransaction, ValidatedStateDiff,
        program::{DEFAULT_PUBLIC_CYCLE_BUDGET, Program},
    };
    use nssa_core::{
        native_token::NATIVE_TOKEN_PROGRAM_ID,
        program::{ReceiveInput, Transition},
    };
    use risc0_zkvm::{ExecutorEnv, default_executor};

    use crate::state_tests::fixtures::{
        ACTIVE_MS, GENESIS_TIMESTAMP_MS, GRACE_MS, MAX_GAS_EXEC, REG_ID, TestSetup, erase_msg,
        erase_tx, extend_msg, extend_tx, load_registration, register, register_msg, register_tx,
        setup, slash_msg, slash_tx,
    };

    /// risc0's per-session limit; no single delivery may cross it.
    const SESSION_LIMIT: u64 = 1 << 25;

    fn programs() -> HashMap<AccountId, Program> {
        HashMap::from([(
            REG_ID,
            load_registration().expect("registration .bin staged"),
        )])
    }

    /// One zkVM session delivering `input`, under the session limit; `Err`
    /// when the guest traps or exceeds the limit.
    fn try_session(program: &Program, input: &ReceiveInput) -> Result<(u64, Transition), String> {
        let mut builder = ExecutorEnv::builder();
        builder.session_limit(Some(DEFAULT_PUBLIC_CYCLE_BUDGET.min(SESSION_LIMIT)));
        Program::write_receive_input(input, &mut builder).expect("frame receive input");
        let env = builder.build().expect("build executor env");
        let info = default_executor()
            .execute(env, program.elf())
            .map_err(|e| format!("{e:#}"))?;
        let payload = nssa_core::from_frame(&info.journal.bytes).expect("framed journal");
        Ok((
            info.cycles(),
            borsh::from_slice(payload).expect("journal decodes as Transition"),
        ))
    }

    /// One zkVM session delivering `input`, which the guest must handle.
    fn session(program: &Program, input: &ReceiveInput) -> (u64, Transition) {
        try_session(program, input).expect("guest trapped or exceeded the session limit")
    }

    /// Actor states keyed by actor, seeded from a state.
    type States = HashMap<Actor, ActorState>;

    /// Deliver one message holding `grants` to `to`, then its sync messages
    /// depth-first in emission order, recording every session. A sync message
    /// holds what lee grants it: the grants its sender attaches, and its
    /// receiver when the sender issued that receiver's PDA seed. Native actors
    /// run as Rust in lee — no session — and are skipped.
    fn deliver(
        programs: &HashMap<AccountId, Program>,
        states: &mut States,
        to: Actor,
        from: Option<Actor>,
        grants: BTreeSet<Actor>,
        message: Vec<u8>,
        log: &mut Vec<(String, u64)>,
    ) {
        if to.program_account_id == NATIVE_TOKEN_PROGRAM_ID {
            return;
        }
        let program = &programs[&to.program_account_id];
        let input = ReceiveInput {
            receiver: to,
            from,
            grants,
            pre_state: states.get(&to).cloned().unwrap_or_default(),
            message,
        };
        let (cycles, transition) = session(program, &input);
        log.push((format!("registration @{}", short(&to.account_id)), cycles));
        if let Some(post) = transition.response.post_state {
            states.insert(to, post);
        }
        for next in transition.response.sync_messages {
            let mut grants = next.grants;
            if next.pda_seeds.iter().any(|seed| {
                AccountId::for_public_pda(&to.program_account_id, seed) == next.to.account_id
            }) {
                grants.insert(next.to);
            }
            deliver(
                programs,
                states,
                next.to,
                Some(to),
                grants,
                next.message,
                log,
            );
        }
    }

    fn short(id: &AccountId) -> String {
        hex::encode(&id.value()[..4])
    }

    /// Every declared actor's state, from `setup`.
    fn states_of(setup: &TestSetup, tx: &PublicTransaction) -> States {
        tx.message()
            .public_context
            .actors
            .keys()
            .map(|actor| {
                (
                    *actor,
                    setup
                        .state
                        .get_account_by_id(actor.account_id)
                        .data
                        .actor_state(actor.program_account_id)
                        .clone(),
                )
            })
            .collect()
    }

    fn whole_tx_cycles(setup: &TestSetup, tx: &PublicTransaction) -> u64 {
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(
            tx,
            &setup.state,
            1,
            setup.now_ms,
            MAX_GAS_EXEC,
        )
        .expect("transaction executes within MAX_GAS_EXEC")
        .1
        .cycles
    }

    /// The grants the root call of `tx` holds: one over every actor declared
    /// `Signer` whose account signs.
    fn root_grants(tx: &PublicTransaction) -> BTreeSet<Actor> {
        let message = tx.message();
        let context = &message.public_context;
        context
            .actors
            .iter()
            .filter(|(actor, authority)| {
                **authority == Authority::Signer
                    && context.authorized_accounts.contains(&actor.account_id)
            })
            .map(|(actor, _)| *actor)
            .collect()
    }

    /// Replay `tx` session by session, print the table, and check it against
    /// lee's whole-transaction count.
    fn measure(label: &str, setup: &TestSetup, tx: &PublicTransaction) -> Vec<(String, u64)> {
        let programs = programs();
        let mut states = states_of(setup, tx);
        let message = tx.message();
        let root = &message.execution.root;
        let mut log = Vec::new();
        deliver(
            &programs,
            &mut states,
            root.to,
            None,
            root_grants(tx),
            root.message.clone(),
            &mut log,
        );

        let sum: u64 = log.iter().map(|(_, c)| c).sum();
        let whole = whole_tx_cycles(setup, tx);
        println!("── {label} ──");
        for (what, cycles) in &log {
            println!("  {what:<32} {cycles:>10}");
        }
        println!(
            "  {:<32} {sum:>10}\n  {:<32} {whole:>10} ({:.1}% of MAX_GAS_EXEC)",
            "sum of sessions",
            "whole tx (lee metering)",
            whole as f64 / MAX_GAS_EXEC as f64 * 100.0
        );
        assert_eq!(
            sum, whole,
            "{label}: the session replay must account for every metered cycle"
        );
        for (what, cycles) in &log {
            assert!(
                *cycles < SESSION_LIMIT,
                "{label}: {what} crosses the session limit"
            );
        }
        assert!(
            whole <= MAX_GAS_EXEC,
            "{label}: {whole} cycles over MAX_GAS_EXEC"
        );
        log
    }

    /// A slashable identity: `id_commitment = Poseidon(secret)`.
    fn slashable() -> ([u8; 32], [u8; 32]) {
        let mut secret = [0u8; 32];
        secret[0] = 0x42;
        let secret_fr = crate::fr_bytes::bytes_le_to_fr(&secret).expect("valid secret");
        let idc = crate::fr_bytes::fr_to_bytes_le(&rln::prelude::Hasher::<
            rln::prelude::PoseidonHash,
        >::hash_single(secret_fr));
        (secret, idc)
    }

    /// Register: the config session (count, index, payment, event) and the
    /// membership's init. Nothing hashes.
    #[test]
    fn register_cycles_under_budget() {
        let setup: TestSetup = setup().expect("guest .bin staged");
        let (_, idc) = slashable();
        let tx = register_tx(&setup, register_msg(&setup, idc, 100));
        let log = measure("Register", &setup, &tx);
        assert_eq!(log.len(), 2, "config, membership");
    }

    /// Slash: the membership session hashes the identity secret, then the
    /// config uncounts the member.
    #[test]
    fn slash_cycles_under_budget() {
        let mut setup: TestSetup = setup().expect("guest .bin staged");
        let (secret, idc) = slashable();
        register(&mut setup, idc, 100);
        let tx = slash_tx(&setup.state, slash_msg(secret, idc));
        let log = measure("Slash", &setup, &tx);
        assert_eq!(log.len(), 2, "membership, config");
    }

    /// Extend: the membership renews and asks the config to charge.
    #[test]
    fn extend_cycles_under_budget() {
        let mut setup: TestSetup = setup().expect("guest .bin staged");
        let (_, idc) = slashable();
        register(&mut setup, idc, 100);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        let tx = extend_tx(
            &setup,
            &setup.payer_key,
            extend_msg(&setup, &setup.payer_id, idc),
        );
        let log = measure("Extend", &setup, &tx);
        assert_eq!(log.len(), 2, "membership, config");
    }

    /// Erase: the membership clears itself and the config uncounts it.
    #[test]
    fn erase_cycles_under_budget() {
        let mut setup: TestSetup = setup().expect("guest .bin staged");
        let (_, idc) = slashable();
        register(&mut setup, idc, 100);
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        let tx = erase_tx(&setup.state, &[&setup.payer_key], erase_msg(&setup, idc));
        let log = measure("Erase", &setup, &tx);
        assert_eq!(log.len(), 2, "membership, config");
    }

    /// `Register`, `Slash`, `Extend` and `Erase` are accepted as the root
    /// call of a transaction only. The in-process chain cannot send them any
    /// other way: a chained call takes a second deployed program to send it,
    /// and this repository builds one guest. So each message is delivered to
    /// the guest directly, framed as lee frames a delivery: once as its
    /// transaction's root, which the guest handles, and once with the same
    /// receiver, grants, state and bytes but from another program's actor,
    /// which it refuses.
    #[test]
    fn a_chained_entry_message_is_refused() {
        let mut setup: TestSetup = setup().expect("guest .bin staged");
        let (secret, idc) = slashable();
        let programs = programs();
        let program = &programs[&REG_ID];
        let caller = Actor::new(AccountId::new([0xCA; 32]), AccountId::new([0xCB; 32]));

        let check = |label: &str, setup: &TestSetup, tx: &PublicTransaction| {
            let message = tx.message();
            let root = &message.execution.root;
            let as_root = ReceiveInput {
                receiver: root.to,
                from: None,
                grants: root_grants(tx),
                pre_state: states_of(setup, tx).remove(&root.to).unwrap_or_default(),
                message: root.message.clone(),
            };
            if let Err(e) = try_session(program, &as_root) {
                panic!("{label}: the guest must handle the root call: {e}");
            }
            let chained = ReceiveInput {
                from: Some(caller),
                ..as_root
            };
            match try_session(program, &chained) {
                Err(e) => println!("{label} from another program: {e}"),
                Ok(_) => panic!("{label}: the guest handled a chained call"),
            }
        };

        check(
            "Register",
            &setup,
            &register_tx(&setup, register_msg(&setup, idc, 100)),
        );
        register(&mut setup, idc, 100);
        check(
            "Slash",
            &setup,
            &slash_tx(&setup.state, slash_msg(secret, idc)),
        );
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + 1;
        check(
            "Extend",
            &setup,
            &extend_tx(
                &setup,
                &setup.payer_key,
                extend_msg(&setup, &setup.payer_id, idc),
            ),
        );
        setup.now_ms = GENESIS_TIMESTAMP_MS + ACTIVE_MS + GRACE_MS + 1;
        check(
            "Erase",
            &setup,
            &erase_tx(&setup.state, &[&setup.payer_key], erase_msg(&setup, idc)),
        );
    }

    /// The deploy path uploads only the user ELF and re-attaches the
    /// protocol's kernel; the loader refuses a `.bin` whose kernel is anything
    /// but `V1COMPAT_ELF`. A staged `.bin` must pass that check as-is.
    #[test]
    fn the_staged_bin_carries_the_canonical_kernel() {
        let path = crate::state_tests::fixtures::guest_binary_dir().join("rln_registration.bin");
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let segments = crate::rln::client::deploy_segment_count(&bytes)
            .unwrap_or_else(|e| panic!("rln_registration.bin is not deployable: {e}"));
        println!(
            "rln_registration.bin: {} B, {segments} deploy segment(s)",
            bytes.len()
        );
    }
}
