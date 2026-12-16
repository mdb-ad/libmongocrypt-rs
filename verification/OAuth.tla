---------------------------- MODULE OAuth -----------------------------
EXTENDS Naturals
\* Concurrent OAuth token acquisition and expiry. Each context is bound to
\* its own named provider (chosen nondeterministically at init, so both
\* shared and isolated provider assignments are explored) and may only hold
\* and dispatch tokens minted by that provider. Two contexts may miss
\* simultaneously and each fetches independently: the model deliberately
\* does NOT assume simultaneous cache misses are coalesced across (or even
\* within) contexts. Expiry clears the provider cache entry, but each
\* context's in-flight token snapshot is stable across expiry.
CONSTANT Clients
CONSTANT Providers            \* named providers, e.g. {"pA", "pB"}

ProvSet == Providers

\* Cache/snapshot cell: sentinel "none" provider means no token; otherwise a
\* provider-minted token. Uniform record shape keeps TLC comparisons typed.
NoTok  == [prov |-> "none", gen |-> 0]
IsTok(x) == x.prov # "none"

VARIABLES provider, phase, cache, snap, genseq, published
vars == <<provider, phase, cache, snap, genseq, published>>

Init == /\ \E binding \in [Clients -> ProvSet] : provider = binding
        /\ phase = [c \in Clients |-> "Start"]
        /\ cache = [p \in ProvSet |-> NoTok]
        /\ snap  = [c \in Clients |-> NoTok]
        /\ genseq = [p \in ProvSet |-> 0]
        /\ published = {}

\* Each context snapshots the provider cache entry (token or missing) at
\* lookup time; the snapshot is its stable view for the rest of the exchange.
Lookup(c) == /\ phase[c] = "Start"
             /\ snap'  = [snap EXCEPT ![c] = cache[provider[c]]]
             /\ phase' = [phase EXCEPT ![c] = "Miss"]
             /\ UNCHANGED <<provider, cache, genseq, published>>

\* Fast path: the snapshot already holds this provider's token, so the
\* context reuses it without a network round trip.
Hit(c) == /\ phase[c] = "Miss"
          /\ IsTok(snap[c])
          /\ phase' = [phase EXCEPT ![c] = "Fetched"]
          /\ UNCHANGED <<provider, cache, snap, genseq, published>>

\* Miss path: the context always performs its own fetch and mints a fresh
\* generation, even if another context just populated the cache for the same
\* provider -- no coalescing of simultaneous misses is assumed.
Acquire(c) == /\ phase[c] = "Miss" /\ ~IsTok(snap[c])
              /\ \E p \in {provider[c]} :
                    /\ genseq' = [genseq EXCEPT ![p] = @ + 1]
                    /\ cache'  = [cache EXCEPT ![p] = [prov |-> p, gen |-> genseq'[p]]]
                    /\ snap'   = [snap EXCEPT ![c] = cache'[p]]
                    /\ published' = published \cup {cache'[p]}
              /\ phase' = [phase EXCEPT ![c] = "Fetched"]
              /\ UNCHANGED provider

Fail(c) == /\ phase[c] = "Miss" /\ ~IsTok(snap[c])
           /\ phase' = [phase EXCEPT ![c] = "Error"]
           /\ UNCHANGED <<provider, cache, snap, genseq, published>>

\* KMS dispatch requires a token: it is enabled only when the context's
\* stable snapshot holds one, and it uses that snapshot, not the live cache.
Dispatch(c) == /\ phase[c] = "Fetched"
               /\ IsTok(snap[c])
               /\ phase' = [phase EXCEPT ![c] = "Done"]
               /\ UNCHANGED <<provider, cache, snap, genseq, published>>

KmsFail(c) == /\ phase[c] = "Fetched"
              /\ phase' = [phase EXCEPT ![c] = "Error"]
              /\ UNCHANGED <<provider, cache, snap, genseq, published>>

\* Provider token cache entry expires. In-flight snapshots are untouched:
\* a context that already holds a token keeps it across expiry.
Expire(p) == /\ IsTok(cache[p])
             /\ cache' = [cache EXCEPT ![p] = NoTok]
             /\ UNCHANGED <<provider, phase, snap, genseq, published>>

Step == \/ (\E c \in Clients : Lookup(c) \/ Hit(c) \/ Acquire(c) \/ Fail(c) \/ Dispatch(c) \/ KmsFail(c))
        \/ (\E p \in ProvSet : Expire(p))

Complete == \A c \in Clients : phase[c] \in {"Done", "Error"}
Next == Step \/ (Complete /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

\* Provider isolation: every token a context holds (snapshot) was minted by
\* its own named provider; the cache only holds tokens under their provider;
\* KMS dispatch (Done) only ever happened with a token in hand.
Safety == /\ \A c \in Clients :
               /\ provider[c] \in ProvSet
               /\ (IsTok(snap[c]) => /\ snap[c].prov = provider[c]
                                     /\ snap[c] \in published)
               /\ (phase[c] = "Done" => IsTok(snap[c]))
          /\ \A p \in ProvSet :
               IsTok(cache[p]) => /\ cache[p].prov = p
                                  /\ cache[p] \in published

\* A context's snapshot never changes once the token is in use (dispatch
\* onwards), in particular across cache expiry.
Stable == [][\A c \in Clients :
               phase[c] \in {"Fetched", "Done"} => snap'[c] = snap[c]]_vars

Progress == <>Complete
=============================================================================
