----------------------------- MODULE Kmip -----------------------------
\* Two keys in a rewrap. Both source and target modes may differ per key.
\* Each operation has exactly one request and at most one successful reply.
CONSTANT Keys
VARIABLES sourceDelegated, targetDelegated, supplied, phase, op, received,
          opened, assigned, active, wrapped, published
config == <<sourceDelegated, targetDelegated, supplied>>
vars == <<config, phase, op, received, opened, assigned, active, wrapped, published>>
Terminal == {"Error", "Done"}
Read(k) == IF k \in sourceDelegated THEN "Decrypt" ELSE "GetSource"
Write(k) == IF k \in targetDelegated THEN "Encrypt" ELSE "GetTarget"
New(k) == IF k \in targetDelegated THEN "Create" ELSE "Register"
Outstanding == {k \in Keys : op[k] # "Finished"}

Init == /\ sourceDelegated \in SUBSET Keys /\ targetDelegated \in SUBSET Keys
        /\ supplied \in SUBSET Keys /\ phase = "Unwrap"
        /\ op = [k \in Keys |-> Read(k)] /\ received = {} /\ opened = {}
        /\ assigned = supplied /\ active = supplied /\ wrapped = {}
        /\ published = FALSE

\* Child replies may arrive in any order. A failed or incomplete exchange
\* aborts the whole parent rather than retrying a non-idempotent operation.
Reply == /\ phase \in {"Unwrap", "Wrap"}
         /\ \E k \in Outstanding \ received : received' = received \cup {k}
         /\ UNCHANGED <<config,phase,op,opened,assigned,active,wrapped,published>>
Abort == /\ phase \notin Terminal /\ phase' = "Error"
         /\ UNCHANGED <<config,op,received,opened,assigned,active,wrapped,published>>
UnwrapDone == /\ phase = "Unwrap" /\ received = Keys
              /\ opened' = received /\ received' = {} /\ phase' = "Wrap"
              /\ op' = [k \in Keys |-> IF k \in supplied THEN Write(k) ELSE New(k)]
              /\ UNCHANGED <<config,assigned,active,wrapped,published>>
Advance(k) == CASE op[k] = New(k) -> "Activate"
                [] op[k] = "Activate" -> Write(k)
                [] OTHER -> "Finished"
WrapDone == /\ phase = "Wrap" /\ received = Outstanding
            /\ assigned' = assigned \cup {k \in received : op[k] = New(k)}
            /\ active' = active \cup {k \in received : op[k] = "Activate"}
            /\ wrapped' = wrapped \cup {k \in received : op[k] = Write(k)}
            /\ op' = [k \in Keys |-> Advance(k)] /\ received' = {}
            /\ phase' = IF wrapped' = Keys THEN "Ready" ELSE "Wrap"
            /\ UNCHANGED <<config,opened,published>>
Finalize == /\ phase = "Ready" /\ phase' = "Done" /\ published' = TRUE
            /\ UNCHANGED <<config,op,received,opened,assigned,active,wrapped>>
Step == Reply \/ Abort \/ UnwrapDone \/ WrapDone \/ Finalize
Next == Step \/ (phase \in Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)
Safety == /\ received \subseteq Outstanding
          /\ wrapped \subseteq active /\ active \subseteq assigned
          /\ (phase \in {"Wrap","Ready","Done"} => opened = Keys)
          /\ (phase \in {"Ready","Done"} => wrapped = Keys)
          /\ (published <=> phase = "Done")
          /\ \A k \in Keys :
             /\ (op[k] = New(k) => k \notin assigned)
             /\ (op[k] = "Activate" => k \in assigned \ active)
             /\ (op[k] = Write(k) => k \in active /\ k \notin wrapped)
             /\ (op[k] = "Finished" <=> k \in wrapped)
Barrier == [][op # op' => received = Outstanding]_vars
Progress == <>(phase \in Terminal)
=======================================================================
