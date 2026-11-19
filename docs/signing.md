This document specifies the signing protocol.
The protocol is split into two main phases, a pre-signing phase

# 1 Preliminaries

Let $\mathbb{G}$ be a cryptographic group, with generator $G$, of prime order $q$.

Let $\text{Hash} : \\{0, 1\\}^* \to \mathbb{F}_q$ denote a hash function used for hashing messages
for signatures.
Let $h : \mathbb{G} \to \mathbb{F}_q$ denote a different "hash function" used for converting points to scalars.
Commonly, this is done by "simply" taking the x coordinate of the affine
representation of a point.
Let $H : \\{0, 1\\}^* \to \\{0, 1\\}^{2\lambda}$ be a generic hash function.

# 2 ECDSA Recap

ECDSA is defined by algorithms for key generation, signing, and verification:

First, key generation:

$$
\begin{aligned}
&\underline{\texttt{Gen}():}\cr
&\ x \xleftarrow{\$} \mathbb{F}_q\cr
&\ X \gets x \cdot G\cr
&\ \texttt{return } (x, X)\cr
\end{aligned}
$$

Next, signing:

$$
\begin{aligned}
&\underline{\texttt{Sign}(x : \mathbb{F}_q, m : \{0, 1\}^*):}\cr
&\ k \xleftarrow{\$} \mathbb{F}_q\cr
&\ R \gets \frac{1}{k} \cdot G\cr
&\ r \gets h(R)\cr
&\ \texttt{retry if } r = 0\cr
&\ s \gets k (\texttt{Hash}(m) + rx)\cr
&\ \texttt{return } (R, s)
\end{aligned}
$$

Note that we deviate slightly from ECDSA specifications by returning
the entire point $R$ instead of just $r$.
This makes it easier for downstream implementations to massage
the result signature into whatever format they need for compatability.

Finally, verification:

$$
\begin{aligned}
&\underline{\texttt{Verify}(X : \mathbb{G}, m : \{0, 1\}^*, (R, s) : \mathbb{G} \times \mathbb{F}_q):}\cr
&\ r \gets h(R)\cr
&\ \texttt{assert } r \neq 0, s \neq 0\cr
&\ \hat{R} \gets \frac{\texttt{Hash}(m)}{s} \cdot G + \frac{r}{s} \cdot X\cr
&\ \texttt{asssert } \hat{R} = R\cr
\end{aligned}
$$

# 3 Presigning

In the setup phase, the parties generated a $t$ threshold sharing
of the private key $x$, with the share of $\mathcal{P}_i$ being $x_i$.
The parties also hold the public key $X = x \cdot G$.

In two prior phases $\sigma \in \\{0, 1\\}$, a set of parties $\mathcal{P}_0^\sigma$ of size $N_0^\sigma$
came together to generate a $t$ threshold sharing of triples $a^\sigma$, $b^\sigma$, $c^\sigma = a^\sigma b^\sigma$
along with values $A^\sigma = a^\sigma \cdot G$, $B^\sigma = b^\sigma \cdot G$ and $C^\sigma = c^\sigma \cdot G$.

In the current phase, a set of parties $\mathcal{P}_ 1 \subseteq \mathcal{P}_ 0^0 \cap \mathcal{P}^1_ 0$
of size $N_1 \geq t$ wish to generate a threshold $t' = t$ sharing
of a pre-signature. Any $t$ correct shares suffice: shares are sent as they are,
and each receiver interpolates over $t$ of those it holds.
One wrong share among a receiver's first $t$ is tolerated once a further correct share arrives.
Only the parties that complete hold an output: a party in $\mathcal{P}_1$ that did not answer holds nothing.
Each party's key share and triple shares must be evaluations at the same point.

**Round 1:**

1. Each $P_i$ checks that $\mathcal{P}_1 \subseteq \mathcal{P}_0^0 \cap \mathcal{P}_0^1$, and that $t' = t$.
2. Each $P_i$ renames:

$$
\begin{aligned}
&k_i \gets a^0_i, &d_i \gets b^0_i,\quad &\text{kd}_i \gets c^0_i\cr
&K \gets A^0, &D \gets B^0,\quad &\text{KD} \gets C^0\cr
&a \gets a^1_i, &b \gets b^1_i,\quad &c \gets c^1_i\cr
&A \gets A^1, &B \gets B^1,\quad &C \gets C^1\cr
\end{aligned}
$$

3. Each $P_i$ sets:

$$
\begin{aligned}
&\text{ka}_i \gets k_i + a_i\cr
&\text{xb}_i \gets x_i + b_i\cr
\end{aligned}
$$

4. $\star$ Each $P_i$ sends $\text{kd}_i$, $\text{ka}_i$ and $\text{xb}_i$ to every other party, in one message.

**Round 2:**

1. $\bullet$ Each $P_i$ waits to receive $\text{kd}_j$, $\text{ka}_j$ and $\text{xb}_j$ from $t - 1$ other parties. Let $\mathcal{Q}$ be these parties and $P_i$.
2. Each $P_i$ sets $\text{kd} \gets \sum_{j \in \mathcal{Q}} \lambda(\mathcal{Q})_j \cdot \text{kd}_j$, and $\text{ka}$ and $\text{xb}$ likewise.
3. $\blacktriangle$ Each $P_i$ *checks* that no $\text{kd}_j$ is zero and that the following hold; see *Retrying* below.

$$
\begin{aligned}
\text{kd} \cdot G &= \text{KD}\cr
\text{ka} \cdot G &= K + A\cr
\text{xb} \cdot G &= X + B
\end{aligned}
$$

**Retrying:** when the check fails, $P_i$ keeps receiving. For each further message it
replaces, in turn, each message of its first $t$ except its own, and checks again.
It continues with the first set that passes, and aborts once every party in
$\mathcal{P}_1$ has answered and no set passed. No opened value is used before the check passed.

4. Each $P_i$ sets: $R \gets \frac{1}{\text{kd}} \cdot D$.
5. Each $P_i$ sets $\sigma_i \gets \text{ka} \cdot x_i - \text{xb} \cdot a_i + c_i$, which is already threshold shared.

**Output:**
The output is the presignature $(R, k, \sigma)$, with $k$ and $\sigma$
threshold shared as $k_1, \ldots$ and $\sigma_1, \ldots$.

# 4 Signing

In the previous phase, a group of parties $\mathcal{P}_1$
generate a presignature $(R, k, \sigma)$, with the values
$k$, $\sigma$ being shared with a threshold of $t$.

In the signing phase, a group of parties $\mathcal{P}_2 \subseteq \mathcal{P}_1$ of size $\geq t$ consumes this presignature
to sign a message $m$, and at least $t$ of them must hold an output of that presigning run.
Any $t$ correct shares suffice: shares are sent as they are,
and each receiver interpolates over $t$ of those it holds, retrying as in presigning when the check fails.
Presigning and signing both start at the first waitpoint of the shared channel,
so their messages must travel in separate sessions.

**Round 1:**

1. Each $P_i$ sets $s_i \gets \text{Hash}(M) \cdot k_i + h(R) \sigma_i$.
2. $\star$ Each $P_i$ sends $s_i$ to every other party.

**Round 2:**

1. $\bullet$ Each $P_i$ waits to receive $s_j$ from $t - 1$ other parties. Let $\mathcal{Q}$ be these parties and $P_i$.
2. Each $P_i$ sets $s \gets \sum_{j \in \mathcal{Q}} \lambda(\mathcal{Q})_j \cdot s_j$.
3. $\blacktriangle$ Each $P_i$ *checks* that $(R, s)$ is a valid ECDSA signature for $m$, retrying with further shares otherwise.
4. Each $P_i$ outputs $(R, s)$.

**Output**

The pair $(R, s)$ is the signature.

