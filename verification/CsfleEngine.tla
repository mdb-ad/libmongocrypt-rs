---------------------------- MODULE CsfleEngine ----------------------------
EXTENDS Naturals
CONSTANTS Keys, Rounds
VARIABLES phase, round, schema, cache, analyzer, required, resolved, received, analyzed, released
vars == <<phase, round, schema, cache, analyzer, required, resolved, received, analyzed, released>>
Terminal == {"Done", "Error"}
Modes == {"Bypass", "Shared", "Daemon", "IndexedRead"}

Init == /\ phase = "Start" /\ round = 1 /\ schema = FALSE /\ cache = {}
        /\ analyzer \in Modes /\ required = {} /\ resolved = {} /\ received = {}
        /\ analyzed = FALSE /\ released = FALSE

\* Each operation either has a local schema, reuses a cached one, or asks
\* the driver for listCollections. Both collection-info states are abstracted.
Start == /\ phase = "Start"
         /\ phase' \in IF analyzer = "IndexedRead" THEN {"Plan"}
                       ELSE IF schema THEN {"Select"} ELSE {"Collinfo", "Select"}
         /\ UNCHANGED <<round,schema,cache,analyzer,required,resolved,received,analyzed,released>>
InfoDone == /\ phase = "Collinfo" /\ schema' = TRUE /\ phase' = "Select"
            /\ UNCHANGED <<round,cache,analyzer,required,resolved,received,analyzed,released>>
\* Alias selectors are resolved before analysis, even for bypass. A later
\* placeholder may request more keys but cannot invalidate this snapshot.
AfterAliases == IF analyzer = "Bypass" THEN "Ready" ELSE "Analysis"
Select == /\ phase = "Select" /\ required' \in SUBSET Keys
          /\ resolved' = required' \cap cache
          /\ phase' = IF required' = resolved' THEN AfterAliases ELSE "AliasKeys"
          /\ UNCHANGED <<round,schema,cache,analyzer,received,analyzed,released>>
Analyze == /\ phase = "Analysis"
           /\ phase' = IF analyzer = "Shared" THEN "Plan" ELSE "Markings"
           /\ UNCHANGED <<round,schema,cache,analyzer,required,resolved,received,analyzed,released>>
Reply == /\ phase = "Markings" /\ phase' = "Plan"
         /\ UNCHANGED <<round,schema,cache,analyzer,required,resolved,received,analyzed,released>>
Plan == /\ phase = "Plan" /\ analyzed' = TRUE
        /\ \E more \in SUBSET Keys : required' = required \cup more
        /\ (analyzer = "IndexedRead" => required' # {})
        /\ resolved' = resolved \cup (required' \cap cache)
        /\ phase' = IF analyzer = "IndexedRead"
                    THEN IF required' = resolved' THEN "Open" ELSE "IndexKeys"
                    ELSE IF required' = resolved' THEN "Ready" ELSE "Keys"
        /\ UNCHANGED <<round,schema,cache,analyzer,received,released>>
\* Only opening the server envelope reveals the user key IDs. The second
\* round is unnecessary if those IDs were already resolved or cached.
Open == /\ phase = "Open"
        /\ \E userKeys \in (SUBSET Keys) \ {{}} : required' = required \cup userKeys
        /\ resolved' = resolved \cup (required' \cap cache)
        /\ received' = {}
        /\ phase' = IF required' = resolved' THEN "Ready" ELSE "Keys"
        /\ UNCHANGED <<round,schema,cache,analyzer,analyzed,released>>
Feed == /\ phase \in {"Keys","IndexKeys","AliasKeys"}
        /\ \E key \in required \ (resolved \cup received) : received' = received \cup {key}
        /\ UNCHANGED <<phase,round,schema,cache,analyzer,required,resolved,analyzed,released>>
KeysDone == /\ phase \in {"Keys","IndexKeys","AliasKeys"}
            /\ IF required = resolved \cup received
               THEN /\ phase' = IF phase = "IndexKeys" THEN "Open"
                                ELSE IF phase = "AliasKeys" THEN AfterAliases ELSE "Ready"
                    /\ resolved' = resolved \cup received
                    /\ cache' = cache \cup received
               ELSE /\ phase' = "Error" /\ UNCHANGED <<resolved,cache>>
            /\ received' = {}
            /\ UNCHANGED <<round,schema,analyzer,required,analyzed,released>>
Finalize == /\ phase = "Ready" /\ phase' = "Done" /\ released' = TRUE
            /\ UNCHANGED <<round,schema,cache,analyzer,required,resolved,received,analyzed>>
Abort == /\ phase \notin Terminal /\ phase' = "Error"
         /\ UNCHANGED <<round,schema,cache,analyzer,required,resolved,received,analyzed,released>>
\* A later context may see retained or expired entries. It never inherits
\* a prior context's uncommitted key replies or analysis result.
Restart == /\ phase \in Terminal /\ round < Rounds /\ round' = round + 1
           /\ phase' = "Start" /\ analyzer' \in Modes
           /\ schema' \in {FALSE,schema} /\ cache' \in SUBSET cache
           /\ required' = {} /\ resolved' = {} /\ received' = {}
           /\ analyzed' = FALSE /\ released' = FALSE
Step == Start \/ InfoDone \/ Select \/ Analyze \/ Reply \/ Plan \/ Open \/ Feed \/ KeysDone \/ Finalize \/ Abort
Next == Step \/ Restart \/ (phase \in Terminal /\ round = Rounds /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)
Safety == /\ required \subseteq Keys /\ cache \subseteq Keys
          /\ resolved \subseteq required /\ received \subseteq required
          /\ (phase \in {"Ready","Done"} => (required = resolved /\ (analyzed \/ analyzer = "Bypass")))
          /\ (phase = "Markings" => analyzer = "Daemon")
          /\ (phase \in {"Analysis","Markings","Plan"} => required = resolved)
          /\ (phase = "AliasKeys" => (~analyzed /\ required # resolved))
          /\ (released <=> phase = "Done")
          /\ (phase = "Open" => (analyzer = "IndexedRead" /\ required = resolved))
          /\ (phase \in {"Keys","IndexKeys"} => (analyzed /\ required # resolved))
Progress == (phase \notin Terminal) ~> (phase \in Terminal)
=============================================================================
