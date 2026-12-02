"""Which case states end which kind of work: one definition every module uses.

A case's lifecycle (socify.cases.TRANSITIONS) has three states with no work ahead: ``closed``, ``cancelled`` (opened by
mistake) and ``false_positive`` (the verdict is in; only closure or reopening remain). Two rules follow from them:

- ``NO_NEW_WORK``: the case is not open work. It is left out of open counts, queues and workload (the claim queue, the
  MSSP command view, response deadlines, the monitoring channels), takes no containment action, cannot be claimed and
  starts no analysis job. A target named only in such a case lends no importance to a containment request.
- ``EVIDENCE_LOCKED``: the case's evidence and records are frozen. Only closure freezes them: a false-positive or
  cancelled case may still be documented (an alert linked as evidence of the false positive, a note on why it was
  cancelled) and may be reopened.

``SQL_NO_NEW_WORK`` and ``SQL_EVIDENCE_LOCKED`` are the same sets as SQL lists, for queries that filter on them.
"""

NO_NEW_WORK = frozenset({"closed", "cancelled", "false_positive"})
EVIDENCE_LOCKED = frozenset({"closed"})

SQL_NO_NEW_WORK = "(" + ", ".join(f"'{state}'" for state in sorted(NO_NEW_WORK)) + ")"
SQL_EVIDENCE_LOCKED = "(" + ", ".join(f"'{state}'" for state in sorted(EVIDENCE_LOCKED)) + ")"
