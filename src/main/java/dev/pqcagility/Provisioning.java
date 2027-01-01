package dev.pqcagility;

import static dev.pqcagility.Pqca.req;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The provisioning service (the provisioning or the policy administration credential): key
 * versions, counterparties, policies, transition actions, rotation jobs, audit checkpoints and the
 * live CBOM. Optional arguments may be null.
 */
public final class Provisioning extends Handle {
  public Provisioning(Map<String, ?> config) {
    super("provisioning", config);
  }

  /** Algorithms of a new key version; null fields take the defaults (AES-256-CTR, ML-DSA-65). */
  public record KeyOptions(String orgId, String encryptionAlgorithm, String kemAlgorithm, String dsAlgorithm,
      String blindIndexAlgorithm, boolean subjectKek) {
    public static final KeyOptions DEFAULTS = new KeyOptions(null, null, null, null, null, false);
  }

  /** Adds the next key version of a label (lock-step); returns its binding. */
  public Map<String, Object> addKeyVersion(String keyLabel, Actor actor, KeyOptions o) {
    KeyOptions k = o == null ? KeyOptions.DEFAULTS : o;
    return call("add_key_version", req("org_id", k.orgId(), "key_label", keyLabel,
        "encryption_algorithm", k.encryptionAlgorithm() == null ? "AES-256-CTR" : k.encryptionAlgorithm(),
        "kem_algorithm", k.kemAlgorithm(),
        "ds_algorithm", k.dsAlgorithm() == null ? "ML-DSA-65" : k.dsAlgorithm(),
        "blind_index_algorithm", k.blindIndexAlgorithm(), "subject_kek", k.subjectKek(), "actor", actor));
  }

  /** Changes a key version's lifecycle status. */
  public void changeKeyStatus(String keyLabel, long keyVersion, String status, String reason, Actor actor,
      String orgId) {
    call("change_key_status", req("org_id", orgId, "key_label", keyLabel, "key_version", keyVersion,
        "status", status, "reason", reason, "actor", actor));
  }

  /** Registers a partner organization; returns its counterparty id. */
  public String registerCounterparty(String partnerOrgId, String displayName, Actor actor, String orgId) {
    return str(call("register_counterparty", req("org_id", orgId, "partner_org_id", partnerOrgId,
        "display_name", displayName, "actor", actor)).get("counterparty_id"));
  }

  /** Suspends, reactivates, or offboards a counterparty. */
  public void setCounterpartyStatus(String counterpartyId, String status, String reason, Actor actor) {
    call("set_counterparty_status", req("counterparty_id", counterpartyId, "status", status, "reason", reason,
        "actor", actor));
  }

  /**
   * Registers a partner's public keys (encryption and/or signature, as Engine.publicKeys returns
   * them). A key with a "fingerprint" is checked against it and refused with fingerprint_mismatch
   * if it differs: set it to the fingerprint the partner confirmed over a second channel.
   */
  public void importCounterpartyKeys(String counterpartyId, String keyLabel, long keyVersion, Actor actor,
      Object encryption, Object signature) {
    call("import_counterparty_keys", req("counterparty_id", counterpartyId, "key_label", keyLabel,
        "key_version", keyVersion, "encryption", encryption, "signature", signature, "actor", actor));
  }

  /** Inserts or updates a wire channel policy (snake_case keys as in the C ABI). */
  public void upsertWireChannelPolicy(Actor actor, Map<String, ?> policy) {
    call("upsert_wire_channel_policy", with(policy, actor));
  }

  /** Inserts or updates a field policy (snake_case keys as in the C ABI: service_name,
   * table_name, column_name, key_label, ...). */
  public void upsertFieldPolicy(Actor actor, Map<String, ?> policy) {
    call("upsert_field_policy", with(policy, actor));
  }

  private static Map<String, Object> with(Map<String, ?> policy, Actor actor) {
    Map<String, Object> m = new LinkedHashMap<>(policy);
    m.put("actor", actor);
    return m;
  }

  /** Assigns a policy profile to a tenant (or as the default when orgId is null); returns the
   * assignment id. */
  public String assignProfile(String profileName, String effectiveFrom, Actor actor, String orgId) {
    return str(call("assign_profile", req("profile_name", profileName, "effective_from", effectiveFrom,
        "org_id", orgId, "actor", actor)).get("assignment_id"));
  }

  /** Evaluates active key versions against their profiles; records transition actions and closes
   * those of key versions a rotation has cut over. Policy administration. */
  public Map<String, Object> evaluatePolicy(String asOf, Actor actor) {
    return call("evaluate_policy", req("as_of", asOf, "actor", actor));
  }

  /** Transition actions, oldest first: by default (states null) the open ones. Page with after,
   * the last action id seen; at most 500 a call. */
  public List<Object> listActions(List<String> states, String orgId, String keyLabel, String after, int limit) {
    Map<String, Object> r = req("org_id", orgId, "key_label", keyLabel, "after", after, "limit", limit);
    if (states != null) r.put("states", states);
    Object a = call("list_actions", r).get("actions");
    return a instanceof List<?> l ? new ArrayList<>(l) : new ArrayList<>();
  }

  /** Moves a transition action on (proposed, approved, in_progress, done, dismissed). Needs the
   * policy administration credential; the database refuses the provisioning one. */
  public void setActionState(String actionId, String state, String reason, Actor actor) {
    call("set_action_state", req("action_id", actionId, "state", state, "reason", reason, "actor", actor));
  }

  /** The live CBOM (CycloneDX 1.6) of the current keys, algorithms and crypto modules. Never
   * contains key material or secret-store references. */
  public Map<String, Object> exportCbom(boolean includeTenants, boolean includeNodes) {
    return call("export_cbom", req("include_tenants", includeTenants, "include_nodes", includeNodes));
  }

  /** Plans a rotation job from one key version to the next; returns the job id. */
  public String planRotation(String keyLabel, long fromVersion, long toVersion, String sourceReplicaRef,
      String targetDatabaseRef, Actor actor, String orgId) {
    return str(call("plan_rotation", req("org_id", orgId, "key_label", keyLabel, "from_version", fromVersion,
        "to_version", toVersion, "source_replica_ref", sourceReplicaRef, "target_database_ref", targetDatabaseRef,
        "actor", actor)).get("job_id"));
  }

  /** Approves a planned job; refused ({@code same_actor}) for the person who planned it. */
  public void approveRotation(String jobId, Actor actor) {
    call("approve_rotation", req("job_id", jobId, "actor", actor));
  }

  /** Starts an approved job (batches may run). */
  public void startRotation(String jobId, Actor actor) {
    call("start_rotation", req("job_id", jobId, "actor", actor));
  }

  /** Cancels a job before cut-over. */
  public void cancelRotation(String jobId, Actor actor) {
    call("cancel_rotation", req("job_id", jobId, "actor", actor));
  }

  /** Records the validation checks of one table (from Engine.validateBatch). */
  public void recordChecks(String jobId, String tableName, Object checks, Actor actor) {
    call("record_checks", req("job_id", jobId, "table_name", tableName, "checks", checks, "actor", actor));
  }

  /** Ends validation; returns whether every recorded check passed. */
  public boolean completeValidation(String jobId, Actor actor) {
    return Boolean.TRUE.equals(call("complete_validation", req("job_id", jobId, "actor", actor)).get("passed"));
  }

  /** Cuts over after a passed validation: the old version stops being used. */
  public void cutOver(String jobId, String reason, Actor actor) {
    call("cut_over", req("job_id", jobId, "reason", reason, "actor", actor));
  }

  /** Verifies the audit hash chain; returns the number of events. */
  public long verifyAuditChain() {
    return num(call("verify_audit_chain", req()).get("events"));
  }

  /** Verifies the audit hash chain and checks it against signed checkpoints kept elsewhere. */
  public long verifyAuditChainWith(List<?> checkpoints, boolean includeStored) {
    return verifyAuditChainWith(checkpoints, includeStored, null);
  }

  /**
   * {@link #verifyAuditChainWith(List, boolean)} that throws {@code store_data_invalid} unless the checkpoints
   * checked meet {@code rule}.
   */
  public long verifyAuditChainWith(List<?> checkpoints, boolean includeStored, CheckpointRule rule) {
    return verifyAuditChainReport(checkpoints, includeStored, rule).events();
  }

  /**
   * Result of {@link #verifyAuditChainReport(List, boolean, CheckpointRule)}.
   *
   * @param events the events in the audit chain, all checked
   * @param checkpointsChecked the distinct checkpoints checked
   * @param checkpointCoveredEvents the events covered by the newest checkpoint checked
   * @param checkpointsSkipped ids of checkpoints signed by a disabled key: not checked
   * @param storedNotInCopies ids of stored checkpoints missing from the copies given (reported only when copies were
   *     given without {@code includeStored}; empty otherwise)
   */
  public record CheckedAuditChain(long events, long checkpointsChecked, long checkpointCoveredEvents,
      List<String> checkpointsSkipped, List<String> storedNotInCopies) {
    /** Lists are copied and never null. */
    public CheckedAuditChain {
      checkpointsSkipped = checkpointsSkipped == null ? List.of() : List.copyOf(checkpointsSkipped);
      storedNotInCopies = storedNotInCopies == null ? List.of() : List.copyOf(storedNotInCopies);
    }
  }

  /**
   * {@link #verifyAuditChainWith(List, boolean, CheckpointRule)}, returning the whole report: the events and what the
   * checkpoints covered ({@code rule} may be null: no minimum).
   */
  public CheckedAuditChain verifyAuditChainReport(List<?> checkpoints, boolean includeStored, CheckpointRule rule) {
    if (checkpoints == null) {
      throw new PqcaException("invalid_request",
          "verifyAuditChainReport needs a list of checkpoints (empty only with includeStored; the chain alone is verifyAuditChain)");
    }
    Map<String, Object> request = req("checkpoints", checkpoints, "include_stored", includeStored);
    CheckpointRule.addTo(request, rule);
    Map<String, Object> r = call("verify_audit_chain", request);
    return new CheckedAuditChain(num(r.get("events")), num(r.get("checkpoints_checked")),
        num(r.get("checkpoint_covered_events")), ids(r.get("checkpoints_skipped")),
        r.containsKey("stored_not_in_copies") ? ids(r.get("stored_not_in_copies")) : List.of());
  }

  private static List<String> ids(Object v) {
    if (!(v instanceof List<?> l)) throw new PqcaException("internal", "the library answered without the expected list");
    List<String> out = new ArrayList<>(l.size());
    for (Object o : l) out.add(String.valueOf(o));
    return out;
  }

  /** Writes a signed checkpoint of the audit chain with audit_checkpoints.signer. */
  public Map<String, Object> writeCheckpoint() {
    return call("write_checkpoint", req());
  }

  /** The checkpoints stored in audit_checkpoints, oldest first. */
  public List<Object> checkpoints() {
    if (!(call("checkpoints", req()).get("checkpoints") instanceof List<?> l)) {
      throw new PqcaException("internal", "the library answered without the expected list");
    }
    return new ArrayList<>(l);
  }

  /** Generates an ML-DSA-65 checkpoint key file: key_file (the private key: keep it in a secrets
   * store) and the public key. */
  public Map<String, Object> generateCheckpointKey() {
    return call("generate_checkpoint_key", req());
  }
}
