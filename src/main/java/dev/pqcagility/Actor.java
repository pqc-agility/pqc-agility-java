package dev.pqcagility;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Who acts, for audit and approvals: canonical lowercase UUIDs, and an optional reference to the
 * request (a ticket, a change number).
 */
public record Actor(String actorId, String correlationId, String requestRef) {
  public Actor(String actorId, String correlationId) {
    this(actorId, correlationId, null);
  }

  Map<String, Object> toMap() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("actor_id", actorId);
    m.put("correlation_id", correlationId);
    m.put("request_ref", requestRef);
    return m;
  }
}
