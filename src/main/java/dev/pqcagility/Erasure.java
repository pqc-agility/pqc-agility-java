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

  /**
   * Releases the retention rule {@code basisRef} of the subject's label {@code keyLabel}; for a rule set without a
   * label, which covers every label of the subject, call {@link #releaseSubjectRetention}. Returns the number
   * released.
   *
   * @throws PqcaException {@code invalid_request} if {@code keyLabel} is null or empty
   */
  public long releaseRetention(String dataSubjectId, String keyLabel, String basisRef, Actor actor, String orgId) {
    requireText("releaseRetention", "keyLabel", keyLabel);
    return retentionRelease(dataSubjectId, keyLabel, basisRef, actor, orgId);
  }

  /** Releases the retention rule {@code basisRef} set without a label (it covers every label of the subject). */
  public long releaseSubjectRetention(String dataSubjectId, String basisRef, Actor actor, String orgId) {
    return retentionRelease(dataSubjectId, null, basisRef, actor, orgId);
  }

  private long retentionRelease(String dataSubjectId, String keyLabel, String basisRef, Actor actor, String orgId) {
    return num(call("release_retention", req("org_id", orgId, "data_subject_id", dataSubjectId,
        "key_label", keyLabel, "basis_ref", basisRef, "actor", actor)).get("released"));
  }

  /**
   * A legal hold placed by {@link #setLegalHold}.
   *
   * @param legalHoldId the hold's identifier; give it to {@link #releaseLegalHold(String, String, Actor, String)}
   *     to release this hold only
   * @param keys the subject's keys now held
   */
  public record LegalHold(String legalHoldId, long keys) {}

  /**
   * Result of {@link #releaseLegalHold}.
   *
   * @param holdsReleased hold records closed
   * @param keys keys released: 0 while another hold on the subject stays open
   */
  public record HoldRelease(long holdsReleased, long keys) {}

  /**
   * Result of {@link #replayErasureEvents(long, Actor)} and
   * {@link #replayErasureEvents(long, Actor, List, Boolean, CheckpointRule)}.
   *
   * @param keysDeleted subject keys deleted again
   * @param holdChanges subject keys whose legal hold was set or released again from the hold records
   */
  public record ReplayReport(long keysDeleted, long holdChanges) {}

  /**
   * Places a legal hold on a data subject: records it, with its own identifier, and holds every key of the subject;
   * erasure waits until every hold on the subject is released. The reason must not contain personal data.
   */
  public LegalHold setLegalHold(String dataSubjectId, String reason, Actor actor, String orgId) {
    Map<String, Object> r = call("set_legal_hold", req("org_id", orgId, "data_subject_id", dataSubjectId,
        "reason", reason, "actor", actor));
    return new LegalHold(str(r.get("legal_hold_id")), num(r.get("keys")));
  }

  /**
   * Releases the hold {@code legalHoldId} (from {@link #setLegalHold}); to release every open hold of the subject,
   * call {@link #releaseAllLegalHolds}. The keys stay held while another hold is open; otherwise a waiting erasure
   * runs at the next processDue.
   *
   * @throws PqcaException {@code invalid_request} if {@code legalHoldId} is null or empty
   */
  public HoldRelease releaseLegalHold(String dataSubjectId, String legalHoldId, Actor actor, String orgId) {
    requireText("releaseLegalHold", "legalHoldId", legalHoldId);
    return releaseHolds(dataSubjectId, legalHoldId, actor, orgId);
  }

  /** Releases every open legal hold of the subject, including holds placed before the hold records existed. */
  public HoldRelease releaseAllLegalHolds(String dataSubjectId, Actor actor, String orgId) {
    return releaseHolds(dataSubjectId, null, actor, orgId);
  }

  private HoldRelease releaseHolds(String dataSubjectId, String legalHoldId, Actor actor, String orgId) {
    Map<String, Object> r = call("release_legal_hold", req("org_id", orgId, "data_subject_id", dataSubjectId,
        "legal_hold_id", legalHoldId, "actor", actor));
    return new HoldRelease(num(r.get("holds_released")), num(r.get("keys")));
  }

  /**
   * Requests erasure of the subject's key {@code keyLabel}; to erase every label, call
   * {@link #requestErasureAllLabels}. Erases what nothing keeps, defers the rest. {@code today} is today's date
   * ({@link #today()}): a later day is refused ({@code invalid_request}), exactly with {@code time_zone} and
   * with one day of tolerance without it (today is then the UTC date).
   *
   * @throws PqcaException {@code invalid_request} if {@code keyLabel} is null or empty
   */
  public Map<String, Object> requestErasure(String dataSubjectId, String keyLabel, String requestRef, String today,
      Actor actor, String orgId) {
    return requestErasure(dataSubjectId, keyLabel, requestRef, today, actor, orgId, false);
  }

  /**
   * {@link #requestErasure(String, String, String, String, Actor, String)}; {@code simulateFutureDate} true accepts a
   * {@code today} after today's date, which is otherwise refused ({@code invalid_request}) as it would erase data
   * before its retention ends: only for tests that move time forward.
   */
  public Map<String, Object> requestErasure(String dataSubjectId, String keyLabel, String requestRef, String today,
      Actor actor, String orgId, boolean simulateFutureDate) {
    requireText("requestErasure", "keyLabel", keyLabel);
    return erasureRequest(dataSubjectId, keyLabel, requestRef, today, actor, orgId, simulateFutureDate);
  }

  /** Requests erasure of every key of the subject (every label), as {@link #requestErasure} does for one. */
  public Map<String, Object> requestErasureAllLabels(String dataSubjectId, String requestRef, String today,
      Actor actor, String orgId) {
    return requestErasureAllLabels(dataSubjectId, requestRef, today, actor, orgId, false);
  }

  /** {@link #requestErasureAllLabels(String, String, String, Actor, String)}, with {@code simulateFutureDate} for tests. */
  public Map<String, Object> requestErasureAllLabels(String dataSubjectId, String requestRef, String today,
      Actor actor, String orgId, boolean simulateFutureDate) {
    return erasureRequest(dataSubjectId, null, requestRef, today, actor, orgId, simulateFutureDate);
  }

  private Map<String, Object> erasureRequest(String dataSubjectId, String keyLabel, String requestRef, String today,
      Actor actor, String orgId, boolean simulateFutureDate) {
    Map<String, Object> request = req("org_id", orgId, "data_subject_id", dataSubjectId, "key_label", keyLabel,
        "request_ref", requestRef, "today", today, "actor", actor);
    if (simulateFutureDate) request.put("simulate_future_date", true);
    return call("request_erasure", request);
  }

  /** A value that narrows a call to one hold or one label: a null one must not mean every hold or label. */
  private static void requireText(String method, String name, String value) {
    if (value == null || value.isEmpty()) {
      throw new PqcaException("invalid_request",
          method + " needs " + name + " as a non-empty string; the method for all of them has its own name");
    }
  }

  /** Erases deferred labels that nothing keeps any more on {@code today} (at most {@code limit}
   * requests): for catching up a missed day; a daily job calls {@link #processDueToday(Actor, int)}. {@code today}
   * after today's date ({@link #today()}) is refused ({@code invalid_request}). Returns one map per erased label, with {@code request_id}, {@code org_id},
   * {@code data_subject_id} and {@code key_label}, so the application can clear the blind indexes
   * and other values it keeps for that label. */
  public List<Map<String, Object>> processDue(String today, Actor actor, int limit) {
    return processDue(today, actor, limit, false);
  }

  /**
   * {@link #processDue(String, Actor, int)}; {@code simulateFutureDate} true accepts a {@code today} after today's
   * date, which is otherwise refused ({@code invalid_request}) as it would erase data before its retention ends: only
   * for tests that move time forward.
   */
  public List<Map<String, Object>> processDue(String today, Actor actor, int limit, boolean simulateFutureDate) {
    Map<String, Object> request = req("today", today, "limit", limit, "actor", actor);
    if (simulateFutureDate) request.put("simulate_future_date", true);
    return erasedLabels(request);
  }

  /**
   * The daily job: {@link #processDue(String, Actor, int)} for today's date in the configured erasure time zone
   * ({@code time_zone}, UTC without one), so the job never passes a date.
   */
  public List<Map<String, Object>> processDueToday(Actor actor, int limit) {
    return erasedLabels(req("limit", limit, "actor", actor));
  }

  /**
   * Today's date ({@code YYYY-MM-DD}) in the library's time zone ({@code time_zone}, an IANA name
   * such as {@code Asia/Kolkata}; UTC without one): the date for {@code requestErasure} and retention rules.
   */
  public String today() {
    Object today = call("today", req()).get("today");
    if (!(today instanceof String s)) throw new PqcaException("internal", "the library answered without the expected date");
    return s;
  }

  /** The library's time zone (configuration {@code time_zone}), or {@code null} when none is configured. */
  public String timeZone() {
    Object zone = call("today", req()).get("time_zone");
    return zone instanceof String s ? s : null;
  }

  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> erasedLabels(Map<String, Object> request) {
    Object erased = call("process_due", request).get("erased");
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

  /**
   * Lifts the tombstone of an erased label, so new values may be written under it again; returns the
   * number of tombstones lifted.
   *
   * <p>Erasure is one-way: give a person who comes back a new data subject id, so their old history
   * stays apart. Keep this for undoing a mistaken erasure, after clearing the person's values from
   * before it: those never open again ({@code key_not_found} before reinstatement,
   * {@code signature_invalid} after it, as they are checked against the new key).
   */
  public long reinstate(String dataSubjectId, String keyLabel, Actor actor, String orgId) {
    return num(call("reinstate", req("org_id", orgId, "data_subject_id", dataSubjectId, "key_label", keyLabel,
        "actor", actor)).get("reinstated"));
  }

  /**
   * Result of {@link #verifyEventChain()}.
   *
   * @param events chained events, all checked
   * @param unchainedBeforeUpgrade events written before the database upgrade that added the chain: counted, not
   *     checked
   * @param lastRowHash the chain's last hash (64 hex digits; 64 zeros while the chain is empty)
   * @param lastErasureEventId the last event in the chain, or {@code null}
   */
  public record EventChainReport(long events, long unchainedBeforeUpgrade, String lastRowHash,
      String lastErasureEventId) {}

  /**
   * Verifies the erasure event hash chain; throws if an event was changed outside the library or inserted between
   * two others, if an event or the chain head is missing, if the events written before the chain began changed, or
   * if a legal hold record has no matching event for its placement or release. Keep the result outside the database
   * and pass it to {@link #verifyEventChainWith(EventChainReport)} next time.
   */
  public EventChainReport verifyEventChain() {
    return report(call("verify_event_chain", req()));
  }

  /**
   * {@link #verifyEventChain()}, and also checks the chain against a report saved from an earlier verification and
   * kept outside the database: its {@code lastRowHash} must still be the hash of event number {@code events}, so
   * events removed up to that position with the chain head set back to match throw too (only those two components
   * are read).
   *
   * @throws PqcaException {@code invalid_request} if {@code previous} is null: a missing report is never read as
   *     "no earlier report"
   */
  public EventChainReport verifyEventChainWith(EventChainReport previous) {
    if (previous == null || previous.lastRowHash() == null) {
      throw new PqcaException("invalid_request",
          "verifyEventChainWith needs the result of an earlier verification; without one, call verifyEventChain");
    }
    return report(call("verify_event_chain", req("previous_events", previous.events(),
        "previous_last_row_hash", previous.lastRowHash())));
  }

  /**
   * Result of {@link #verifyEventChainWithCheckpoints(List, boolean)}.
   *
   * @param report the {@link #verifyEventChain()} result
   * @param checkpointsChecked the distinct checkpoints checked: those given, plus the stored ones if asked for
   * @param checkpointCoveredEvents the events covered by the newest checkpoint checked
   * @param checkpointsSkipped ids of checkpoints signed by a disabled key: not checked
   * @param storedNotInCopies ids of stored checkpoints missing from the copies given (reported only when copies were
   *     given without {@code includeStored}; empty otherwise)
   */
  public record CheckedEventChain(EventChainReport report, long checkpointsChecked, long checkpointCoveredEvents,
      List<String> checkpointsSkipped, List<String> storedNotInCopies) {
    /** The result without coverage details (as before 0.2.0). */
    public CheckedEventChain(EventChainReport report, long checkpointsChecked) {
      this(report, checkpointsChecked, 0, List.of(), List.of());
    }

    /** Lists are copied and never null. */
    public CheckedEventChain {
      checkpointsSkipped = checkpointsSkipped == null ? List.of() : List.copyOf(checkpointsSkipped);
      storedNotInCopies = storedNotInCopies == null ? List.of() : List.copyOf(storedNotInCopies);
    }
  }

  /**
   * {@link #verifyEventChain()}, and also checks the chain against signed checkpoints under
   * {@code erasure_checkpoints.trusted_keys} ({@code audit_checkpoints.trusted_keys} without that section): pass the copies kept outside the database (the maps
   * {@link #writeErasureCheckpoint()} returned); {@code includeStored} also checks the rows in
   * {@code data_subject_erasure_checkpoints}. A rebuilt chain, removed events, an unknown key, a checkpoint of the
   * audit chain, or one past the end of the chain throw.
   */
  public CheckedEventChain verifyEventChainWithCheckpoints(List<?> checkpoints, boolean includeStored) {
    return verifyEventChainWithCheckpoints(checkpoints, includeStored, (CheckpointRule) null);
  }

  /**
   * {@link #verifyEventChainWithCheckpoints(List, boolean)} that throws {@code store_data_invalid} unless the
   * checkpoints checked meet {@code rule}.
   */
  public CheckedEventChain verifyEventChainWithCheckpoints(List<?> checkpoints, boolean includeStored,
      CheckpointRule rule) {
    Map<String, Object> request = req("checkpoints", checkpoints, "include_stored", includeStored);
    CheckpointRule.addTo(request, rule);
    return checked(checkpoints, request);
  }

  /**
   * {@link #verifyEventChainWithCheckpoints(List, boolean)} that also checks a report saved from an earlier
   * verification, as {@link #verifyEventChainWith(EventChainReport)} does.
   *
   * @throws PqcaException {@code invalid_request} if {@code previous} is null
   */
  public CheckedEventChain verifyEventChainWithCheckpoints(List<?> checkpoints, boolean includeStored,
      EventChainReport previous) {
    return verifyEventChainWithCheckpoints(checkpoints, includeStored, previous, null);
  }

  /**
   * {@link #verifyEventChainWithCheckpoints(List, boolean, EventChainReport)} that throws {@code store_data_invalid}
   * unless the checkpoints checked meet {@code rule}.
   *
   * @throws PqcaException {@code invalid_request} if {@code previous} is null
   */
  public CheckedEventChain verifyEventChainWithCheckpoints(List<?> checkpoints, boolean includeStored,
      EventChainReport previous, CheckpointRule rule) {
    if (previous == null || previous.lastRowHash() == null) {
      throw new PqcaException("invalid_request",
          "previous is the result of an earlier verification; without one, leave it out");
    }
    Map<String, Object> request = req("checkpoints", checkpoints, "include_stored", includeStored,
        "previous_events", previous.events(), "previous_last_row_hash", previous.lastRowHash());
    CheckpointRule.addTo(request, rule);
    return checked(checkpoints, request);
  }

  private CheckedEventChain checked(List<?> checkpoints, Map<String, Object> request) {
    if (checkpoints == null) {
      throw new PqcaException("invalid_request",
          "verifyEventChainWithCheckpoints needs a list of checkpoints (empty only with includeStored; the chain alone is verifyEventChain)");
    }
    Map<String, Object> r = call("verify_event_chain", request);
    return new CheckedEventChain(report(r), num(r.get("checkpoints_checked")),
        num(r.get("checkpoint_covered_events")), ids(r.get("checkpoints_skipped")),
        r.containsKey("stored_not_in_copies") ? ids(r.get("stored_not_in_copies")) : List.of());
  }

  private static List<String> ids(Object v) {
    if (!(v instanceof List<?> l)) throw new PqcaException("internal", "the library answered without the expected list");
    List<String> out = new ArrayList<>(l.size());
    for (Object o : l) out.add(String.valueOf(o));
    return out;
  }

  /**
   * Writes a signed checkpoint of the erasure event chain with {@code erasure_checkpoints.signer}
   * ({@code audit_checkpoints.signer} without that section; erasure operator credential). Keep the returned record outside the database too: a write-once
   * bucket, a ticket, or a log service.
   */
  public Map<String, Object> writeErasureCheckpoint() {
    return call("write_erasure_checkpoint", req());
  }

  /** The checkpoints stored in {@code data_subject_erasure_checkpoints}, oldest first. */
  public List<Object> erasureCheckpoints() {
    if (!(call("erasure_checkpoints", req()).get("checkpoints") instanceof List<?> l)) {
      throw new PqcaException("internal", "the library answered without the expected list");
    }
    return new ArrayList<>(l);
  }

  private EventChainReport report(Map<String, Object> r) {
    return new EventChainReport(num(r.get("events")), num(r.get("unchained_before_upgrade")),
        (String) r.get("last_row_hash"), (String) r.get("last_erasure_event_id"));
  }

  /**
   * After a restore of the subject keys from a backup taken at {@code sinceDatetimeEpoch} (microseconds since the
   * Unix epoch, not later than now): verifies the event chain first (throws if it fails), then deletes again every key
   * erased since (a key created after its erasure is kept) and every key with a tombstone, and sets legal holds again
   * from the hold records. Each data subject whose keys changed gets a {@code replayed} event recorded under
   * {@code actor}. Safe to repeat.
   */
  public ReplayReport replayErasureEvents(long sinceDatetimeEpoch, Actor actor) {
    return replayErasureEvents(sinceDatetimeEpoch, actor, null, null, null);
  }

  /**
   * {@link #replayErasureEvents(long, Actor)} that first checks the chain against signed checkpoints: with trusted
   * keys under {@code erasure_checkpoints.trusted_keys} ({@code audit_checkpoints.trusted_keys} without that section), the stored ones are checked by default
   * (without trusted keys, the hash chain alone, and a rule with minCheckpoints of 1 or more then throws). {@code checkpoints}
   * adds copies kept outside the database (null: none), {@code includeStored} says whether the stored ones count
   * (null: yes when keys are trusted), and {@code rule} throws {@code store_data_invalid} unless that much was
   * checked (null: no rule).
   */
  public ReplayReport replayErasureEvents(long sinceDatetimeEpoch, Actor actor, List<?> checkpoints,
      Boolean includeStored, CheckpointRule rule) {
    Map<String, Object> request = req("since_datetime_epoch", sinceDatetimeEpoch, "actor", actor);
    if (checkpoints != null) request.put("checkpoints", checkpoints);
    if (includeStored != null) request.put("include_stored", includeStored);
    CheckpointRule.addTo(request, rule);
    Map<String, Object> r = call("replay_erasure_events", request);
    return new ReplayReport(num(r.get("keys_deleted")), num(r.get("hold_changes")));
  }
}
