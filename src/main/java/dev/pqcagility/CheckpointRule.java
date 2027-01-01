package dev.pqcagility;

import java.util.Map;

/**
 * How much a verification against signed checkpoints must cover: at least {@code minCheckpoints} distinct checkpoints
 * checked, and at least {@code minCoveredEvents} events covered by the newest one. A verification that checks less
 * throws {@code store_data_invalid}. Both are zero or more. {@link #NONE} adds no minimum; a verification still
 * refuses to pass when no checkpoint at all was checked.
 *
 * @param minCheckpoints distinct checkpoints that must be checked
 * @param minCoveredEvents events the newest checked checkpoint must cover
 */
public record CheckpointRule(long minCheckpoints, long minCoveredEvents) {
  /** No coverage rule. */
  public static final CheckpointRule NONE = new CheckpointRule(0, 0);

  /**
   * @throws PqcaException {@code invalid_request} if a value is negative
   */
  public CheckpointRule {
    if (minCheckpoints < 0 || minCoveredEvents < 0) {
      throw new PqcaException("invalid_request", "minCheckpoints and minCoveredEvents are zero or more");
    }
  }

  /** The rule as request fields; a missing rule is none. */
  static void addTo(Map<String, Object> request, CheckpointRule rule) {
    if (rule == null) return;
    request.put("min_checkpoints", rule.minCheckpoints);
    request.put("min_covered_events", rule.minCoveredEvents);
  }
}
