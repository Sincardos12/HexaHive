import multiprocessing
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry
from hexahive.vote_journal import VoteJournal


def _approve_worker(registry_path, governance_path, policy, genesis_signature, approval, accepted_at, queue):
    try:
        registry = ValidatorRegistry(registry_path)
        authority = GovernanceAuthority(
            governance_path, policy, registry, genesis_signature=genesis_signature,
        )
        authority.approve(approval, now=accepted_at)
        queue.put("approved")
    except Exception as exc:
        queue.put(f"rejected:{type(exc).__name__}:{exc}")


def _bind_policy_worker(journal_path, policy, queue):
    try:
        VoteJournal(journal_path).bind_round_policy(policy)
        queue.put("bound")
    except Exception as exc:
        queue.put(f"rejected:{type(exc).__name__}:{exc}")


def _collect_process_results(processes, queue):
    results = [queue.get(timeout=15) for _ in processes]
    for process in processes:
        process.join(timeout=15)
        if process.is_alive():
            process.terminate()
            process.join()
        assert process.exitcode == 0
    return results


def test_two_processes_cannot_count_same_validator_approval_twice(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry_path = str(tmp_path / "validators.db")
    governance_path = str(tmp_path / "governance.db")
    registry = ValidatorRegistry(registry_path)
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    approver = Ed25519PrivateKey.generate()
    approver_id = registry.register(
        "approver", approver.public_key(), roles={"validator", "guardian"}, effective_at=0,
    )
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        governance_path, policy, registry, genesis_signature=genesis_signature,
    )
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=policy, action="CONCURRENT_TEST", payload={"value": 7},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="concurrent-approval", created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    approval = GovernanceApproval.create(
        proposal=proposal, approver_role="guardian",
        private_key=approver, signed_at=now + 1,
    )

    queue = ctx.Queue()
    processes = [
        ctx.Process(
            target=_approve_worker,
            args=(registry_path, governance_path, policy, genesis_signature,
                  approval, now + 2, queue),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    results = _collect_process_results(processes, queue)
    assert results.count("approved") == 1
    assert sum(result.startswith("rejected:GovernanceError:") for result in results) == 1

    certificate = authority.certificate(proposal.proposal_id, now=now + 4)
    authority.verify_certificate(
        certificate, action="CONCURRENT_TEST", payload={"value": 7}, now=now + 5,
    )


def test_two_processes_cannot_bind_different_policies_to_same_round(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    path = str(tmp_path / "shared-votes.db")
    journal = VoteJournal(path)
    keys = [Ed25519PrivateKey.generate().public_key() for _ in range(3)]
    key_ids = [ValidatorRegistry.key_id(key) for key in keys]
    first = RoundPolicy("testnet", "shared-round", frozenset(key_ids[:2]), 1, epoch=1)
    second = RoundPolicy("testnet", "shared-round", frozenset(key_ids), 2, epoch=1)

    queue = ctx.Queue()
    processes = [
        ctx.Process(target=_bind_policy_worker, args=(path, policy, queue))
        for policy in (first, second)
    ]
    for process in processes:
        process.start()
    results = _collect_process_results(processes, queue)
    assert results.count("bound") == 1
    assert sum(result.startswith("rejected:ValueError:Round policy is immutable") for result in results) == 1

    stored = journal.round_policy("testnet", "shared-round")
    assert stored["policy_hash"] in {first.policy_hash, second.policy_hash}
