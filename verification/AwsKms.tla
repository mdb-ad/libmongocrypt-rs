------------------------------- MODULE AwsKms -------------------------------
EXTENDS Naturals
CONSTANTS Children, MaxRetries
VARIABLES phase, credentials, retryEnabled, round, child, retries, decrypted, published
vars == <<phase, credentials, retryEnabled, round, child, retries, decrypted, published>>
All(s) == [i \in Children |-> s]
Terminal == {"Done", "Error"}

\* Two keys in an AWS-to-AWS rewrap. Credential acquisition is driver-owned.
Init == /\ credentials \in BOOLEAN /\ retryEnabled \in BOOLEAN
        /\ phase = IF credentials THEN "Keys" ELSE "Credentials"
        /\ round = "Decrypt" /\ child = All("Pending") /\ retries = All(0)
        /\ decrypted = FALSE /\ published = FALSE

Provide == /\ phase = "Credentials" /\ credentials' = TRUE /\ phase' = "Keys"
           /\ UNCHANGED <<round, child, retries, decrypted, published>>
VaultDone == /\ phase = "Keys" /\ phase' = "KMS"
             /\ UNCHANGED <<credentials, round, child, retries, decrypted, published>>

\* The driver may obtain and feed distinct children in any order. One partial
\* feed abstracts a finite sequence of nonempty chunks before completion.
Exchange(i) == /\ phase = "KMS" /\ child[i] # "Complete"
               /\ \/ /\ child[i] \in {"Pending", "Retry"}
                     /\ child' = [child EXCEPT ![i] = "Active"]
                     /\ UNCHANGED retries
                  \/ /\ child[i] = "Active"
                     /\ child' = [child EXCEPT ![i] = "Partial"]
                     /\ UNCHANGED retries
                  \/ /\ child[i] \in {"Active", "Partial"}
                     /\ child' = [child EXCEPT ![i] = "Complete"]
                     /\ UNCHANGED retries
                  \/ /\ child[i] \in {"Active", "Partial"}
                     /\ retryEnabled /\ retries[i] < MaxRetries
                     /\ retries' = [retries EXCEPT ![i] = @ + 1]
                     /\ child' = [child EXCEPT ![i] = "Retry"]
               /\ UNCHANGED <<phase, credentials, round, decrypted, published>>

KmsDone == /\ phase = "KMS" /\ child = All("Complete")
           /\ IF round = "Decrypt"
              THEN /\ round' = "Encrypt" /\ decrypted' = TRUE
                   /\ child' = All("Pending") /\ retries' = All(0) /\ UNCHANGED phase
              ELSE /\ phase' = "Ready" /\ UNCHANGED <<round, decrypted, child, retries>>
           /\ UNCHANGED <<credentials, published>>
Finalize == /\ phase = "Ready" /\ phase' = "Done" /\ published' = TRUE
            /\ UNCHANGED <<credentials, round, child, retries, decrypted>>
Fail == /\ phase \notin Terminal /\ phase' = "Error"
        /\ UNCHANGED <<credentials, round, child, retries, decrypted, published>>
Step == /\ UNCHANGED retryEnabled
        /\ (Provide \/ VaultDone \/ (\E i \in Children : Exchange(i)) \/ KmsDone \/ Finalize \/ Fail)
Next == Step \/ (phase \in Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)
Safety == /\ (phase \in {"Keys", "KMS", "Ready", "Done"} => credentials)
          /\ (round = "Encrypt" <=> decrypted)
          /\ (phase \in {"Ready", "Done"} => decrypted /\ child = All("Complete"))
          /\ (published <=> phase = "Done")
          /\ \A i \in Children : retries[i] <= MaxRetries /\ (retries[i] > 0 => retryEnabled)
RoundBarrier == [][round # round' => child = All("Complete")]_vars
Progress == <>(phase \in Terminal)
=============================================================================
