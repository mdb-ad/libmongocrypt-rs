-------------------------- MODULE CacheLifecycle --------------------------
\* Three independent contexts contend for the same two selectors. Each cold
\* fetch is tagged by its writer, so even a torn pair of valid keys is visible.
CONSTANT Clients
Keys == {"UUID", "Alias"}
Empty == [k \in Keys |-> "missing"]
Batch(c) == [k \in Keys |-> c]
VARIABLES phase, staged, cache, pinned, published
vars == <<phase, staged, cache, pinned, published>>

Init == /\ phase = [c \in Clients |-> "Start"]
        /\ staged = [c \in Clients |-> {}]
        /\ cache = Empty /\ pinned = [c \in Clients |-> Empty]
        /\ published = {}

Lookup(c) == /\ phase[c] = "Start"
             /\ phase' = [phase EXCEPT ![c] = IF cache = Empty THEN "Fetch" ELSE "Ready"]
             /\ pinned' = [pinned EXCEPT ![c] = cache]
             /\ UNCHANGED <<cache, staged, published>>

Feed(c) == /\ phase[c] = "Fetch"
           /\ \E k \in Keys \ staged[c] : staged' = [staged EXCEPT ![c] = @ \cup {k}]
           /\ UNCHANGED <<phase, cache, pinned, published>>

Commit(c) == /\ phase[c] = "Fetch" /\ staged[c] = Keys
             /\ cache' = Batch(c) /\ published' = published \cup {c}
             /\ pinned' = [pinned EXCEPT ![c] = cache']
             /\ phase' = [phase EXCEPT ![c] = "Ready"]
             /\ UNCHANGED staged

Finish(c) == /\ phase[c] \in {"Ready", "Fetch"}
             /\ phase' = [phase EXCEPT ![c] = IF @ = "Ready" THEN "Done" ELSE "Error"]
             /\ UNCHANGED <<cache, staged, pinned, published>>

Expire == /\ cache # Empty /\ cache' = Empty
          /\ UNCHANGED <<phase, staged, pinned, published>>
Step == Expire \/ (\E c \in Clients : Lookup(c) \/ Feed(c) \/ Commit(c) \/ Finish(c))
Complete == \A c \in Clients : phase[c] \in {"Done", "Error"}
Next == Step \/ (Complete /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

Valid == {Batch(c) : c \in published}
Safety == /\ cache \in Valid \cup {Empty}
          /\ \A c \in published : staged[c] = Keys /\ phase[c] \in {"Ready", "Done"}
          /\ \A c \in Clients : IF phase[c] \in {"Ready", "Done"}
                                THEN pinned[c] \in Valid ELSE pinned[c] = Empty
Stable == [][\A c \in Clients : pinned[c] # Empty => pinned'[c] = pinned[c]]_vars
Progress == <>Complete
=============================================================================
