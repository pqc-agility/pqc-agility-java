package dev.pqcagility;

import static dev.pqcagility.Pqca.req;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Retention-aware erasure (the erasure operator's database user). Optional arguments may be null. */
public final class Erasure extends Handle {
  public Erasure(Map<String, ?> config) {
    super("erasure", config);
  }

  /** Records a retention rule (keyLabel null: every label): keep until a date, or for days after
   * a trigger; returns the constraint id. Give either until, or trigger and days. */
  public String setRetention(String dataSubjectId, String basisRef, Actor actor, String orgId, String keyLabel,
      String until, String trigger, Integer days) {
    Map<String, Object> rule = trigger == null ? req("until", until) : req("trigger", trigger, "days", days);
    return str(call("set_retention", req("org_id", orgId, "data_subject_id", dataSubjectId, "key_label", keyLabel,
        "basis_ref", basisRef, "rule", rule, "actor", actor)).get("constraint_id"));
  }

  /** Records that the application's trigger occurred; returns the number of constraints it dated. */
  public long recordTrigger(String dataSubjectId, String triggerName, String occurredOn, Actor actor, String orgId) {
    return num(call("record_trigger", req("org_id", orgId, "data_subject_id", dataSubjectId,
        "trigger_name", triggerName, "occurred_on", occurredOn, "actor", actor)).get("constraints"));
  }

  /** Releases a retention rule; returns the number released. */
  public long releaseRetention(String dataSubjectId, String basisRef, Actor actor, String orgId, String keyLabel) {
    return num(call("release_retention", req("org_id", orgId, "data_subject_id", dataSubjectId,
        "key_label", keyLabel, "basis_ref", basisRef, "actor", actor)).get("released"));
  }

  /** Places a legal hold on every key of a data subject; returns the number of keys. */
  public long setLegalHold(String dataSubjectId, String reason, Actor actor, String orgId) {
    return num(call("set_legal_hold", req("org_id", orgId, "data_subject_id", dataSubjectId, "reason", reason,
        "actor", actor)).get("keys"));
  }

  /** Releases a legal hold; a waiting erasure runs at the next processDue. */
  public long releaseLegalHold(String dataSubjectId, Actor actor, String orgId) {
    return num(call("release_legal_hold", req("org_id", orgId, "data_subject_id", dataSubjectId, "actor", actor))
        .get("keys"));
  }

  /** Requests erasure (keyLabel null: every label): erases what nothing keeps, defers the rest. */
  public Map<String, Object> requestErasure(String dataSubjectId, String requestRef, String today, Actor actor,
      String orgId, String keyLabel) {
    return call("request_erasure", req("org_id", orgId, "data_subject_id", dataSubjectId, "key_label", keyLabel,
        "request_ref", requestRef, "today", today, "actor", actor));
  }

  /** The daily job: erases deferred labels that nothing keeps any more (at most {@code limit}
   * requests). Returns one map per erased label, with {@code request_id}, {@code org_id},
   * {@code data_subject_id} and {@code key_label}, so the application can clear the blind indexes
   * and other values it keeps for that label. */
  @SuppressWarnings("unchecked")
  public List<Map<String, Object>> processDue(String today, Actor actor, int limit) {
    Object erased = call("process_due", req("today", today, "limit", limit, "actor", actor)).get("erased");
    if (!(erased instanceof List<?> list)) throw new PqcaException("internal", "the library answered without the expected list");
    List<Map<String, Object>> out = new ArrayList<>(list.size());
    for (Object o : list) {
      if (!(o instanceof Map<?, ?>)) throw new PqcaException("internal", "the library answered without the expected list");
      out.add((Map<String, Object>) o);
    }
    return out;
  }

  /** Cancels a pending request. */
  public void cancelRequest(String requestId, String reason, Actor actor) {
    call("cancel_request", req("request_id", requestId, "reason", reason, "actor", actor));
  }

  /** Lifts the tombstone of an erased label, so new values may be written under it again. */
  public long reinstate(String dataSubjectId, String keyLabel, Actor actor, String orgId) {
    return num(call("reinstate", req("org_id", orgId, "data_subject_id", dataSubjectId, "key_label", keyLabel,
        "actor", actor)).get("reinstated"));
  }
}
