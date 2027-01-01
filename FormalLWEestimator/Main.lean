/-
Copyright (c) 2026 Kotaro Matsuoka. All rights reserved.
Released under MIT license as described in the file LICENSE.
Authors: Kotaro Matsuoka
-/

import FormalProof4FHE.LWE.Estimator.Estimate
import FormalProof4FHE.LWE.Estimator.Certificate

open FormalProof4FHE.LWE.Estimator

/-!
# FormalLWEestimator Command-Line Interface

Runnable verified alternative to `lwe-estimator` (`lattice-estimator` LWE module),
backed by the formally proved library in `FormalProof4FHE.LWE.Estimator`.
-/

namespace FormalLWEestimator

private def usage : String :=
"FormalLWEestimator — Formally Proved LWE Security Estimator (Lean 4)

Usage:
  lwe-estimate list-schemes
  lwe-estimate list-lwr-schemes
  lwe-estimate list-ntru-schemes
  lwe-estimate list-sis-schemes
  lwe-estimate list-lpn-schemes
  lwe-estimate rough   <scheme | custom-flags> [--json]
  lwe-estimate full    <scheme | custom-flags> [--model <model>] [--with-hybrid] [--max-mem <bits>] [--quantum] [--json]
  lwe-estimate tight   <scheme | custom-flags> [--model <model>] [--simulator <gsa|cn11|cn11_nq|zgsa|lgsa|pnj-bkz|li-nguyen|sdbkz|bsw18>] [--jump <J>] [--max-mem <bits>] [--json]
  lwe-estimate quantum <scheme | custom-flags> [--tight] [--simulator <sim>] [--qram|--no-qram] [--with-hybrid] [--max-mem <bits>] [--json]
  lwe-estimate lwr <rough|full|tight|sinc> <lwr-scheme | custom-flags> [--lwr-mode <mode>] [--model <model>] [--simulator <sim>] [--with-hybrid] [--max-mem <bits>] [--json]
  lwe-estimate ntru <rough|full|tight|quantum|usvp|dsd|bdd|hybrid|mitm> <ntru-scheme | custom-flags> [--ntru-type <matrix|circulant|fixed>] [--model <model>] [--simulator <sim>] [--tight] [--qram|--no-qram] [--json]
  lwe-estimate sis <rough|full|tight|quantum|lattice|large_norm> <sis-scheme | custom-flags> [--sis-bound <B>] [--norm <2|oo>] [--model <model>] [--simulator <gsa|lgsa|cn11|zgsa>] [--tight] [--exact-lift] [--json]
  lwe-estimate lpn <rough|full|tight|quantum|gauss|pooled_gauss|bkw|prange|stern|bjmm|both_may|reg_isd|alg_rsd|sd2|dual3|ring_halving|lattice> <lpn-scheme | custom-flags> [--lpn-mod <f2|fp:<p>|z2k:<bits>|zq:<q>>] [--lpn-noise <bern:<r>|exact:<t>|regular:<t>>] [--lpn-form <primal|dual>] [--json]
  lwe-estimate attack <usvp|prob_usvp|refined_usvp|too_many_hints|slide_rlb|wang24_pnjbkz|lsf_tradeoff|qram_sieve|bdd|two_step_bdd|two_step_lb|two_step_lb_d4f|two_step_egv|qtwo_step_bdd|qtwo_step_egv|module_bkz|mprimal_sim|galois_module|ideal_rep_bdd|kcov_rlwe|module_enum|subfield_ntru|ntru_fatigue|split_sieve|wagner_sis|bdd_hybrid|bdd_mitm_hybrid|gv_batched|block_hybrid|block_mitm|qblock_hybrid|primal_meet_lwe|rot_primal_meet_lwe|qrot_primal_meet_lwe|drop_and_solve|edrop_and_solve|egv|gv|ehg|ehg_unbal|hg|qegv|qehg|dual|dual_hybrid|qdual_hybrid|rot_dual_hybrid|dual_enum|dual_exact_enum|qaug_dual|dual_coding|dual_hybrid_arb|dual_meet_lwe|dual_mitm_fhe|rot_dual_mitm_fhe|dual_ms_lsc|rot_dual_ms_lsc|qdual_ms_lsc|qrot_dual_ms_lsc|dual_provable|dual_provable_ms|dual_provable_lams|dual_provable_fft|dual_provable_proj|dual_sieve_check|bkw|bkw_sieve|kf15_bkw|q_bkw|arora-gb|cfr_algebraic|may21_mitm|may21_rep1|km21_lsh_mitm> <scheme | custom-flags> [--model <model>] [--simulator <gsa|cn11|cn11_nq|zgsa|lgsa|pnj-bkz|li-nguyen|sdbkz|bsw18>] [--jump <J>] [--conductor <c>] [--galois-order <g>] [--linf-bound <s>] [--qram|--no-qram] [--max-qram <bits>] [--max-mem <bits>] [--mem-cost-exp <r>] [--json]
  lwe-estimate simulate <gsa|cn11|cn11_nq|zgsa|lgsa|pnj-bkz|li-nguyen|sdbkz|bsw18|mbkz> --d <d> --n <n> --q <q> --beta <beta> [--conductor <c>] [--jump <J>] [--xi <r>] [--tau <r|none>] [--dual]
  lwe-estimate certify             <scheme | custom-flags> --bits <B> [--model <model>] [--max-beta <M>] [--emit-cert <path.lean>]
  lwe-estimate certify-core        <scheme | custom-flags> --bits <B> [--model <model>] [--max-beta <M>] [--emit-cert <path.lean>]
  lwe-estimate certify-all         <scheme | custom-flags> --bits <B> [--model <model>] [--max-beta <M>] [--max-svp <S>] [--unbounded] [--with-ms-lsc] [--with-primal-hybrid] [--with-twostep] [--d4f] [--emit-cert <path.lean>]
  lwe-estimate certify-hybrid      <scheme | custom-flags> --bits <B> [--model <model>] [--plain] [--emit-cert <path.lean>]
  lwe-estimate certify-twostep     <scheme | custom-flags> --bits <B> [--model <model>] [--d4f] [--emit-cert <path.lean>]
  lwe-estimate certify-hints       <scheme | custom-flags> --bits <B> [--model <model>] [--perfect-hints <k>] [--modular-hints <k>:<M>] [--approx-hints <k>:<σ>] [--short-vec-hints <k>] [--ineq-hints <k>[:<a>[:<p>]]] [--emit-cert <path.lean>]
  lwe-estimate certify-provable-dual <scheme | custom-flags> --bits <B> [--model <model>] [--max-beta <M>] [--general] [--classic] [--unbounded] [--small-secret-mod <p>] [--emit-cert <path.lean>]
  lwe-estimate certify-provable-primal <scheme | custom-flags> --bits <B> [--model <model>] [--emit-cert <path.lean>]
  lwe-estimate certify-lwr         <lwr-scheme | custom-flags> --bits <B> [--lwr-mode <mode>] [--model <model>] [--max-beta <M>] [--renyi] [--unbounded] [--with-twostep] [--d4f] [--emit-cert <path.lean>]
  lwe-estimate certify-ntru        <ntru-scheme | custom-flags> --bits <B> [--model <model>] [--provable] [--with-hybrid] [--mitm-hybrid] [--with-babai] [--with-mitm] [--quantum] [--emit-cert <path.lean>]
  lwe-estimate certify-sis         <sis-scheme | custom-flags> --bits <B> [--model <model>] [--provable] [--lgsa] [--with-wagner] [--with-split-sieve] [--no-d4f] [--quantum] [--unbounded-m] [--emit-cert <path.lean>]
  lwe-estimate certify-lpn         <lpn-scheme | custom-flags> --bits <B> [--quantum] [--prec <P>] [--no-sd2] [--no-isd] [--with-covering-bkw] [--with-rep-safe] [--ell-max <E>] [--tail-bits <B_tail>] [--weight-floor <t0>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-hybrid-lwe-lpn --lwe-bits <B1> --lpn-bits <B2> --k-bits <k> --bits <B> [--hedged] [--w-bits <W>] [--lwe-scheme <S>] [--lpn-scheme <P>] [--model <model>] [--quantum] [--prec <P>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-cheap-sampler  --src-bits <B0> --bits <B> --n <nSrc> --m <m> --j <J> --nu <r> [--sigma <r> --tail-bound <B_cut> | --L <r> --beta <r> --theta <r>] [--prec <P>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-other-law      --src-bits <B0> --log2-kl <L> --bits <B> --n <nSrc> --rho <rho> [--prec <P>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-leaky-error    --src-bits <B0> --bits <B> --n <n> --q <q> --k-leaks <k> [--prec <P>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-primal-dual    --src-bits <B0> --bits <B> --n <n> --r <r> --p <p> [--e <e>] [--prec <P>] [--emit-cert <path.lean>] [--json]
  lwe-estimate certify-exact-to-regular --src-bits <B0> --bits <B> --n <n> --t <t> --block-len <B_len> --alpha <alpha> [--field] [--emit-cert <path.lean>] [--json]
  lwe-estimate find-params  <max-logq|min-n|min-h|lwr-max-p|lwr-min-n|ntru-max-q|ntru-min-n|sis-max-bound|sis-min-n|lpn-min-n|lpn-min-noise> <scheme | custom-flags> --bits <B> [--model <model>] [--tight] [--certify] [--emit-cert <path.lean>] [--lwr-mode <mode>] [--simulator <sim>] [--provable] [--lgsa] [--unbounded-m] [--max-mem <bits>] [--quantum] [--json]

Custom parameter flags (instead of or overriding a named scheme):
  --n <nat>               LWE dimension n
  --q <nat>               Modulus q (supports 2^k syntax, e.g. 2^32)
  --m <nat|oo>            Sample count m (default: oo)
  --ring-degree <nat>     Negacyclic ring degree N for RLWE/MLWE (supports 2^k, default: 1)
  --module-rank <nat>     Module rank k for MLWE (sets n = k * N when ring-degree > 1)
  --rlwe                  Mark instance as Ring-LWE (ringDegree := n, moduleRank := 1)
  --grover                Enable Grover square-root speedup for enhanced hybrid attacks
  --small-secret-mod <p>  Small-secret prime modulus p for Qu–Xu dual_provable_ms
  --xs <dist>             Secret distribution
  --xe <dist>             Error distribution
  --p <nat>               LWR target rounded modulus p (supports 2^k syntax)
  --offset <int|nearest|floor>  LWR rounding offset o (default: nearest = q/2)
  --lwr-mode <mode>       one-unknown (Thm 3.4) | module-one-unknown (Ring R_q) |
                          short-secret (Thm 5.2) | few-more (Prop 6.1) |
                          same-dim (Thm 6.2a) | same-dim-b (Thm 6.2b) |
                          heuristic (default: one-unknown)
  --psi <dist>            Narrow LWE error ψ for few-more / same-dim (default: cb:2)
  --added-noise <dist>    Pre-rounding additive noise ψ for Thm 5.1 / 5.2
  --j <nat>               Extra unknowns J for few-more (Prop 6.1, default: auto)
  --g <nat>               Spare-sample parameter g for short-secret (Thm 5.2, default: 32)
  --max-mem <bits>        Filter attacks exceeding 2^<bits> memory
  --max-qram <bits>       Bound QRAM capacity to 2^<bits> for qram_sieve (arXiv:2410.15565)
  --mem-cost-exp <r>      Physical random-access RAM cost exponent α (e.g. 1/3 or 1/2; 0 for BGJ15-Stream 2024/739)
  --max-depth <bits>      Quantum circuit depth limit MAXDEPTH = 2^<bits> (CRYPTO 2024 2023/1423)
  --matrix-sparsity <k>   Public matrix row sparsity k for k-sparse-matrix LWE (2026/1550)
  --targets <T>           Number of simultaneous targets T sharing matrix A (supports 2^k)
  --quantum               Use quantum cost model (ChaLoy21 + Grover, 2026/366 Table F.1)
  --json                  Emit machine-readable JSON output
  --simulator <sim>       gsa | cn11 | cn11_nq | zgsa | lgsa | pnj-bkz | li-nguyen | sdbkz | bsw18 (default: gsa)
  --ntru-type <type>      matrix | circulant | fixed (for ntru / certify-ntru)
  --sis-bound <rat>       SIS admissible solution norm bound β (alias: --length-bound)
  --norm <norm>           2 | l2 | oo | inf | linf (for sis / certify-sis)
  --provable              Use GH-free & GSA-free Blichfeldt–Stirling / Mordell certifier (certify-ntru / certify-sis ℓ₂ & ℓ_∞)
  --lgsa                  Use Dilithium LGSA q-ary plateau certifier on ℓ_∞ SIS (certify-sis / find-params sis-*)
  --with-mitm             Include kernel-certified NTRU secret-support & May21 Rep-0 MITM check (certify-ntru)
  --mitm-hybrid           Use Odlyzko/MITM guessScale=1/2 in classical NTRU Hybrid & Babai certifiers (certify-ntru)
  --with-babai            Include kernel-certified NTRU Babai Nearest-Plane (η=1) hybrid check (certify-ntru)
  --with-wagner           Include kernel-certified Wagner-SIS_∞ check on ℓ_∞ SIS (certify-sis)
  --with-split-sieve      Include kernel-certified Ramakrishna Split-Sieve check on ℓ_∞ SIS (certify-sis)
  --no-d4f                Disable d4f in Split-Sieve certification (certify-sis --with-split-sieve)
  --unbounded-m           Certify Euclidean SIS across all sample counts d ≥ max(n+1, β) (certify-sis)
  --exact-lift            Use exact discrete convolution for sis large_norm lifting probability
  --lpn-mod <mod>         LPN modulus: f2 | fp:<p> | z2k:<bits> | zq:<q> (default: f2)
  --lpn-noise <noise>     LPN noise: bern:<num>/<den> | exact:<t> | regular:<t> (also --tau, --weight, --regular)
  --lpn-form <form>       LPN formulation: primal | dual (also --dual)
  --prec <P>              Dyadic interval precision bits for certify-lpn / hybrid / cheap-sampler (default: 16)
  --no-sd2 / --no-isd     Skip SD 2.0 or Generalized ISD in certify-lpn
  --with-covering-bkw     Include covering-code BKW certifier (∀ a, b, ρ ≥ 0) in certify-lpn
  --with-rep-safe         Include representation-safe universal ISD certifier (∀ p, ℓ ≤ ellMax) in certify-lpn
  --ell-max <E>           Window bound ℓ_max for --with-rep-safe (default: 64)
  --tail-bits <B_tail>    Certify binomial lower-tail weight floor Pr[W ≤ t₀] ≤ 2^{-B_tail} + Prange/ISD (certify-lpn)
  --weight-floor <t0>     Explicit weight floor t₀ for --tail-bits (default: auto tightest certified floor)
  --log2-kl <L>           Upper bound log₂(K·L) on Rényi-2 divergence product for certify-other-law
  --rho <rho>             Local-ring residue field size ρ ≥ 2 for certify-other-law
  --k-leaks <k>           Number of leaked linear error equations k for certify-leaky-error
  --r <r>                 Number of parity-check rows r ≥ 11 for certify-primal-dual
  --e <e>                 Prime-power exponent e ≥ 1 for ZMod (p^e) in certify-primal-dual (default: 1)
  --t <t>                 Source exact Hamming weight t for certify-exact-to-regular (LWYY24 Thm 2)
  --block-len <B_len>     Source block length B ≥ 1 for certify-exact-to-regular
  --alpha <alpha>         Regularity expansion factor α ≥ 2 for certify-exact-to-regular
  --field                 Emit general finite-field [Field F] theorem (default: ZMod 2) in certify-exact-to-regular
  --lwe-bits <B1>         Source LWE security bits for certify-hybrid-lwe-lpn
  --lpn-bits <B2>         Source binary LPN security bits for certify-hybrid-lwe-lpn
  --k-bits <k>            Number of binary LPN layers k for certify-hybrid-lwe-lpn (000063 Thm 6.1 / LWYY24 Thm 5)
  --hedged                Require BOTH LWE and LPN branches to clear --bits (true disjunctive hLWE ∨ hLPN certificate)
  --w-bits <W>            Optional small-noise bit-width w for checkHybridLWELPNConsistency with --lwe-scheme
  --lwe-scheme / --lpn-scheme  Optional source LWE/LPN presets to also certify in certify-hybrid-lwe-lpn
  --src-bits <B0>         Source LWE/LPN security bits for certify-cheap-sampler (000063 Thm 6.5)
  --nu <r>                Ring non-unit fraction ν for certify-cheap-sampler
  --sigma <r> --tail-bound <B>  Discrete Gaussian tail-cut parameters for certify-cheap-sampler
  --L <r> --beta <r> --theta <r>  Explicit signed-shift L¹ norm, remainder β, and Chernoff θ for certify-cheap-sampler
  --jump <J>              Pump-and-Jump step size J >= 1 for pnj-bkz (default: auto)
  --linf-bound <s>        Infinity-norm bound s for split_sieve (2026/3399) / wagner_sis (2025/575)
  --perfect-hints <k>     DDGR20 perfect linear hints reducing rank n -> n - k
  --modular-hints <k>:<M> DDGR20 k independent mod-M hints (+k*ln(M) log-det)
  --approx-hints <k>:<σ>  DDGR20 k approximate hints with Gaussian noise stddev σ
  --ineq-hints <k>[:<a>[:<p>]]  DGHK22/HMSPR23 k inequality hints (threshold α, correctness p)
  --fault-prob <f>        HMSPR23 fault injection reliability f ∈ (0, 1] for df_hints
  --model <name>          ADPS16 | ADPS16-quantum | ADPS16-paranoid | ChaLoy21 |
                          ChaLoy21-d4f | BCSS23 | BCSS23-d4f | AGPS20-G | AGPS20-GE19 | BDGL16 | LaaMosPol14 |
                          HK3Sieve | HK4Sieve | CL23-C3 | CL23-C4 | Q3Sieve | CL23-Q4-opt | CL23-Q4 | GDD26 |
                          BGJ15-Stream | G6K | Jaq24-3D | Jaq24-2D | Duc22 |
                          CheNgu12 | ABFKSW20 | ABLR21 | QEnum | Kyber | GJ21 | MATZOV (default: MATZOV)

Distribution syntax (<dist>):
  binary | ternary | cb:<eta> | dg:<num>[/<den>] | dga:<num>/<den>:<q> |
  umod:<q> | uniform:<a>:<b> | tuniform:<b> | sparse-binary:<h> |
  sparse-ternary:<p>[:<m>] | block-binary:<blocks>:<len> | block-ternary:<blocks>:<len>
"

private def parseNatPow (s : String) : Option Nat :=
  match s.splitOn "^" with
  | [base, exp] => do
    let b ← base.toNat?
    let e ← exp.toNat?
    return b ^ e
  | _ => s.toNat?

/-- Secondary `.blockBinary k B` free-hint lattice/algebraic/guessing check (`LMSS23` + `2026/2848`):
whenever `p.blockBinaryCertParams = some pBB` (`n' = k * (B - 1)` after eliminating one coordinate per
block via `∑_{j=0}^{B-1} s_j = 1`), requires `pBB` to ALSO pass primal uSVP/BDD, Dual/DualHybrid,
CodedBKW, AroraGB, and Guess at `bits`! -/
private def checkBlockBinaryFreeHints (p : LWEParams) (model : RedCostModel) (bits : Rat)
    (unbounded qCert : Bool) (maxBeta maxSvp certPrec : Nat) : Bool :=
  match p.blockBinaryCertParams with
  | none => true
  | some pBB =>
    let pBBNorm := pBB.normalize certPrec
    let rawSp : Rat := pBBNorm.xs.jointMinEntropyBits pBBNorm.n certPrec
    let spBits : Rat := if rawSp ≤ 0 then 1 / 1000000 else rawSp
    if !unbounded then
      PrimalUSVP.certifyLowerBound pBB model bits maxBeta certPrec &&
      PrimalHybrid.certifyBDDLowerBound pBB model bits maxBeta maxSvp certPrec &&
      Dual.certifyDualLowerBound pBB model bits maxBeta (99 / 100) certPrec &&
      Dual.certifyDualHybridLowerBound pBB model bits maxBeta spBits (99 / 100) certPrec &&
      CodedBKW.certifyLowerBound pBB bits spBits (99 / 100) certPrec
    else
      let effSp : Rat := if qCert then spBits / 2 else spBits
      let hasLin := decide (0 < model.linearSlopeLower)
      let okU :=
        PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded pBB model bits true 16 certPrec ||
        PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded pBB model bits false 16 certPrec
      let okBdd :=
        if hasLin then
          PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded pBB model bits true 16 16 certPrec ||
          PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded pBB model bits false 8 8 certPrec
        else
          PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded pBB model bits true 16 16 certPrec ||
          PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded pBB model bits false 8 8 certPrec
      let okPlainDual :=
        Dual.certifyDualAllModelsTrulyUnbounded pBB model bits (99 / 100) 16 certPrec &&
        Dual.certifyDualHybridAllModelsTrulyUnbounded pBB model bits effSp (99 / 100) 8 16 certPrec
      let okDual :=
        if okPlainDual then true
        else
          let hShanRawBB := max spBits (pBBNorm.xs.jointShannonLowerBits pBBNorm.n certPrec)
          let hShanBB := if qCert then hShanRawBB / 2 else hShanRawBB
          let mPenBB : Rat := if qCert then 1 else 3 / 2
          let pExp : Rat := 2076 / 10000
          (Dual.certifyDualAllRhoAllModelsTrulyUnbounded pBB model bits pExp 1 (99 / 100) 16 certPrec &&
           Dual.certifyDualHybridAllRhoAllModelsTrulyUnbounded pBB model bits effSp hShanBB mPenBB pExp 1 (99 / 100) 8 16 certPrec) ||
          (let rhoM : Rat := if model.sieveRhoLower > 1 then model.sieveRhoLower else 1
           Dual.certifyDualLowerBoundAmortizedTrulyUnbounded pBB model bits pExp (99 / 100) 16 certPrec rhoM &&
           Dual.certifyDualHybridLowerBoundAmortizedTrulyUnbounded pBB model bits effSp hShanBB mPenBB pExp (99 / 100) 8 16 certPrec rhoM)
      let okBkw :=
        if qCert then CodedBKW.certifyQuantumLowerBound pBB bits spBits (99 / 100) certPrec
        else CodedBKW.certifyLowerBound pBB bits spBits (99 / 100) certPrec
      let gbOm : Rat := if qCert then 1 else 2
      let okGb :=
        if (AroraGB.boundedEquationsAt pBBNorm pBBNorm.n certPrec).isSome then
          AroraGB.certifySteinerHybridGBFullLowerBound pBB bits effSp 1 gbOm none certPrec ||
          AroraGB.certifySteinerHybridGBLowerBound pBB bits effSp 1 gbOm none certPrec
        else
          0 ≤ (pBBNorm.xe.varianceInterval (pBBNorm.m.getD pBBNorm.n) certPrec).lo &&
          (AroraGB.certifyTailCutGaussianAlgebraicLowerBound pBB bits effSp 1 gbOm (if qCert then 1 / 2 else 1) certPrec ||
           AroraGB.certifyFiniteSampleTailCutGBLowerBound pBB bits effSp 1 gbOm (if qCert then 1 / 2 else 1) none certPrec)
      let okGuess :=
        if (Guess.exactSupportLog2 pBBNorm.xs pBBNorm.n certPrec).isSome then
          if qCert then
            Guess.certifySupportLowerBound pBB bits true certPrec &&
            Guess.certifyQuantumMITMAndRep0LowerBound pBB bits certPrec
          else
            Guess.certifySupportLowerBound pBB bits false certPrec &&
            Guess.certifyMITMAndRep0LowerBound pBB bits certPrec
        else
          Guess.certifyAnySecretGuessLowerBound pBB bits spBits qCert certPrec
      okU && okBdd && okDual && okBkw && okGb && okGuess

private def parseRatStr (s : String) : Option Rat :=
  match s.splitOn "/" with
  | [numStr, denStr] => do
    let num ← numStr.toInt?
    let den ← denStr.toNat?
    guard (den > 0)
    return (num : Rat) / (den : Rat)
  | [single] =>
    match single.splitOn "." with
    | [intStr, fracStr] => do
      let neg := intStr.startsWith "-"
      let absIntStr := if neg then (intStr.drop 1).toString else intStr
      let iPart ← absIntStr.toNat?
      let fPart ← fracStr.toNat?
      let scale : Nat := 10 ^ fracStr.length
      let mag : Rat := (iPart : Rat) + (fPart : Rat) / (scale : Rat)
      return if neg then -mag else mag
    | _ => do
      let z ← single.toInt?
      return (z : Rat)
  | _ => none

private def parseDist (s : String) : Option NoiseDist :=
  if s == "binary" then some NoiseDist.binary
  else if s == "ternary" then some NoiseDist.ternary
  else
    match s.splitOn ":" with
    | ["cb", eta] => do return .centeredBinomial (← eta.toNat?)
    | ["dg", sd] => do return .discreteGaussian (← parseRatStr sd) 0
    | ["dga", α, q] => do return .discreteGaussianAlpha (← parseRatStr α) (← parseNatPow q) 0
    | ["umod", q] => do return NoiseDist.uniformMod (← parseNatPow q)
    | ["uniform", a, b] => do return .uniform (← a.toInt?) (← b.toInt?)
    | ["tuniform", b] => do return .tUniform (← b.toNat?)
    | ["sparse-binary", h] => do return NoiseDist.sparseBinary (← h.toNat?)
    | ["sparse-ternary", p] => do
      let pv ← p.toNat?
      return .sparseTernary pv pv
    | ["sparse-ternary", p, m] => do
      return .sparseTernary (← p.toNat?) (← m.toNat?)
    | ["block-binary", k, b] => do
      return .blockBinary (← k.toNat?) (← b.toNat?)
    | ["block-ternary", k, b] => do
      return .blockTernary (← k.toNat?) (← b.toNat?)
    | _ => none

private def parseModel (s : String) : Option RedCostModel :=
  match s.toLower with
  | "adps16" | "adps16-classical" => some (.ADPS16 .classical)
  | "adps16-quantum" => some (.ADPS16 .quantum)
  | "adps16-paranoid" => some (.ADPS16 .paranoid)
  | "chaloy21" => some .ChaLoy21
  | "chaloy21-d4f" | "chaloy21_d4f" | "qd4f" => some .ChaLoy21_d4f
  | "bcss23" => some .BCSS23
  | "bcss23-d4f" | "bcss23_d4f" => some .BCSS23_d4f
  | "agps20" | "agps20-g" | "agps20_g" => some .AGPS20_G
  | "agps20-ge19" | "agps20_ge19" | "agps20-3d" => some .AGPS20_GE19
  | "bdgl16" => some .BDGL16
  | "laamospol14" => some .LaaMosPol14
  | "hk3sieve" | "hk3" => some .HK3Sieve
  | "hk4sieve" | "hk4" => some .HK4Sieve
  | "cl23-c3" | "cl23_c3" | "cl23-3sieve" => some .CL23_C3
  | "cl23-c4" | "cl23_c4" | "cl23-4sieve" => some .CL23_C4
  | "q3sieve" | "q3" => some .Q3Sieve
  | "cl23-q4-opt" | "cl23_q4_opt" | "q4sieve-opt" => some .CL23_Q4_opt
  | "cl23-q4" | "cl23_q4" | "q4sieve" => some .CL23_Q4
  | "gdd26" | "provable-svp" | "provable" => some .GDD26
  | "bgj15-stream" | "bgj15_stream" | "bgj3" => some .BGJ15_Stream
  | "g6k" | "g6k-pump" => some .G6K
  | "subsieve" | "sub-sieve" | "2021/141" => some .SubSieve
  | "jaq24-3d" | "jaq24_3d" | "jaques3d" => some .Jaq24_3D
  | "jaq24-2d" | "jaq24_2d" | "jaques2d" => some .Jaq24_2D
  | "duc22" | "duc22-bdgl" | "duc22_bdgl" => some .Duc22
  | "chengu12" => some .CheNgu12
  | "abfksw20" => some .ABFKSW20
  | "ablr21" => some .ABLR21
  | "qenum" | "qablr21" => some (.QEnum none)
  | "kyber" => some .Kyber
  | "gj21" => some .GJ21
  | "matzov" => some .MATZOV
  | _ => none

private def parseSimulator (s : String) : Option SimulatorKind :=
  match s.toLower with
  | "gsa" => some .gsa
  | "cn11" => some .cn11
  | "cn11_nq" | "cn11-nq" | "cn11nq" => some .cn11Nq
  | "zgsa" => some .zgsa
  | "lgsa" => some .lgsa
  | "pnj-bkz" | "pnjbkz" | "pnj" => some (.pnjBkz 0)
  | "li-nguyen" | "linguyen" | "ln20" | "provable-bkz" => some .liNguyen
  | "sdbkz" | "mw16" | "self-dual" | "self-dual-bkz" => some .sdbkz
  | "bsw18" | "head-concavity" | "prob-bkz" => some .bsw18
  | _ => none

private def simToSISShape (s : SimulatorKind) : SIS.SISShapeModel :=
  match s with
  | .gsa => .gsa
  | .lgsa => .lgsa
  | .cn11 | .cn11Nq => .cn11
  | .zgsa => .zgsa
  | _ => .gsa

private def parseNTRUType (s : String) : Option NTRU.NTRUType :=
  match s.toLower with
  | "matrix" => some .matrix
  | "circulant" => some .circulant
  | "fixed" => some .fixed
  | _ => none

private def parseSISNorm (s : String) : Option SIS.SISNorm :=
  match s.toLower with
  | "2" | "l2" | "euclid" | "euclidean" => some .l2
  | "oo" | "inf" | "linf" | "infinity" => some .linf
  | _ => none

private def parseLPNModulus (s : String) : Option LPN.LPNModulus :=
  let low := s.toLower
  if low == "f2" || low == "gf2" || low == "2" then some .f2
  else
    match low.splitOn ":" with
    | ["fp", pStr] => (parseNatPow pStr).map LPN.LPNModulus.primeField
    | ["z2k", bStr] => bStr.toNat?.map LPN.LPNModulus.pow2Ring
    | ["zq", qStr] => (parseNatPow qStr).map LPN.LPNModulus.generalMod
    | _ => none

private def parseLPNNoise (s : String) : Option LPN.LPNNoiseModel :=
  match s.toLower.splitOn ":" with
  | ["bern", rStr] | ["bernoulli", rStr] => (parseRatStr rStr).map LPN.LPNNoiseModel.bernoulli
  | ["exact", tStr] | ["hw", tStr] => tStr.toNat?.map LPN.LPNNoiseModel.exactWeight
  | ["regular", tStr] | ["reg", tStr] | ["rhw", tStr] => tStr.toNat?.map LPN.LPNNoiseModel.regularWeight
  | _ => none

private def parseLPNForm (s : String) : Option LPN.LPNForm :=
  match s.toLower with
  | "primal" => some .primal
  | "dual" | "sd" | "syndrome" => some .dual
  | _ => none

private def lookupScheme (name : String) : Option LWEParams :=
  (Schemes.allSchemes.find? fun (k, _) => k.toLower == name.toLower).map Prod.snd

private def lookupLWRScheme (name : String) : Option LWR.LWRParams :=
  (LWR.Presets.allLWRPresets.find? fun (k, _) => k.toLower == name.toLower).map Prod.snd

private structure ParsedOpts where
  params : LWEParams := Schemes.Kyber512
  hasParams : Bool := false
  lwrParams : LWR.LWRParams := LWR.Presets.Note62_Rounding
  hasLWRParams : Bool := false
  ntruParams : NTRU.NTRUParams := { n := 508, q := 2048, xs := NoiseDist.uniformMod 3, xe := NoiseDist.uniformMod 3, m := 0, ntruType := .matrix, tag := "" }
  hasNTRUParams : Bool := false
  sisParams : SIS.SISParams := { n := 512, q := 12289, lengthBound := 512, m := none, norm := .l2, tag := "" }
  hasSISParams : Bool := false
  lpnParams : LPN.LPNParams := LPN.LPNPresets.LPN_768_1_4
  hasLPNParams : Bool := false
  lpnModExplicit : Bool := false
  lpnRegularFlag : Bool := false
  lpnNoSD2 : Bool := false
  lpnNoISD : Bool := false
  lpnNoBKW : Bool := false
  lpnNoPrange : Bool := false
  lpnNoInfo : Bool := false
  lpnWithCoveringBKW : Bool := false
  lpnWithRepSafe : Bool := false
  lpnEllMax : Nat := 64
  lpnTailBitsOpt : Option Rat := none
  lpnWeightFloorOpt : Option Nat := none
  ntruMitmHybrid : Bool := false
  ntruWithBabai : Bool := false
  log2KLOpt : Option Rat := none
  rhoOpt : Option Nat := none
  kLeaksOpt : Option Nat := none
  rDualOpt : Option Nat := none
  pPrimeOpt : Option Nat := none
  eExpOpt : Option Nat := none
  tWeightOpt : Option Nat := none
  blockLenOpt : Option Nat := none
  alphaOpt : Option Nat := none
  exactToRegField : Bool := false
  certPrecOpt : Option Nat := none
  lweBitsOpt : Option Rat := none
  lpnBitsOpt : Option Rat := none
  kBitsOpt : Option Nat := none
  hybridHedged : Bool := false
  hybridWBitsOpt : Option Nat := none
  hybridLWEScheme : Option LWEParams := none
  hybridLPNScheme : Option LPN.LPNParams := none
  srcBitsOpt : Option Rat := none
  nuOpt : Option Rat := none
  sigmaOpt : Option Rat := none
  tailBoundOpt : Option Nat := none
  cheapLOpt : Option Rat := none
  cheapBetaOpt : Option Rat := none
  cheapThetaOpt : Option Rat := none
  provableCert : Bool := false
  unboundedM : Bool := false
  exactLift : Bool := false
  explicitSim : Bool := false
  withMITM : Bool := false
  useLGSA : Bool := false
  withWagner : Bool := false
  withSplitSieve : Bool := false
  noD4f : Bool := false
  lwrOffsetExplicit : Bool := false
  lwrModeName : String := "one-unknown"
  lwrPsi : NoiseDist := .centeredBinomial 2
  lwrJ : Option Nat := none
  lwrG : Nat := 32
  model : RedCostModel := .MATZOV
  simulator : SimulatorKind := .gsa
  withHybrid : Bool := false
  grover : Bool := false
  quantum : Bool := false
  jsonOutput : Bool := false
  maxMem : Option Rat := none
  maxQram : Option Rat := none
  memCostExp : Rat := 0
  linfBound : Option Nat := none
  maxDepthLog2 : Option Nat := none
  maxSvp : Option Nat := none
  smallSecretMod : Option Nat := none
  conductor : Option Nat := none
  useD4f : Bool := false
  withTwoStep : Bool := false
  unboundedCert : Bool := false
  tightSearch : Bool := false
  certifyParams : Bool := false
  qram : Bool := true
  hints : PrimalUSVP.LWEHints := {}
  faultProb : Option Rat := none
  log2Targets : Rat := 40
  targetBits : Option Rat := none
  maxBeta : Option Nat := none
  emitCertPath : Option String := none
  simD : Option Nat := none
  simBeta : Option Nat := none
  simXi : Rat := 1
  simTau : Option Rat := some 1
  simDual : Bool := false
  simJump : Option Nat := none
  polyConstB : Int := 1
  evalRoot : Option Int := none
  renyiPrec : Option Nat := none
  generalDual : Bool := false
  classicDual : Bool := false
  renyiLwr : Bool := false
  withMSLSC : Bool := false
  withPrimalHybrid : Bool := false
  plainHybrid : Bool := false
  explicitModel : Bool := false

private partial def parseFlags (args : List String) (acc : ParsedOpts) : Except String ParsedOpts :=
  match args with
  | [] =>
    if acc.hasParams || acc.hasLWRParams || acc.hasNTRUParams || acc.hasSISParams || acc.hasLPNParams then .ok acc
    else .error "No scheme name or custom --n/--q/--xs/--xe parameters specified."
  | "--n" :: val :: rest =>
    match parseNatPow val with
    | some n => parseFlags rest { acc with
        params := { acc.params with n },
        lwrParams := { acc.lwrParams with n },
        ntruParams := { acc.ntruParams with n },
        sisParams := { acc.sisParams with n },
        lpnParams := { acc.lpnParams with n },
        hasParams := true, hasLWRParams := true, hasNTRUParams := true, hasSISParams := true, hasLPNParams := true }
    | none => .error s!"Invalid --n value: {val}"
  | "--q" :: val :: rest =>
    match parseNatPow val with
    | some q =>
      let newOff := if acc.lwrOffsetExplicit then acc.lwrParams.offset else (q / 2 : Int)
      let newLpnMod :=
        if acc.lpnModExplicit then acc.lpnParams.modulus
        else if q == 2 then .f2 else .generalMod q
      parseFlags rest { acc with
        params := { acc.params with q },
        lwrParams := { acc.lwrParams with q, offset := newOff },
        ntruParams := { acc.ntruParams with q },
        sisParams := { acc.sisParams with q },
        lpnParams := { acc.lpnParams with modulus := newLpnMod },
        hasParams := true, hasLWRParams := true, hasNTRUParams := true, hasSISParams := true, hasLPNParams := true }
    | none => .error s!"Invalid --q value: {val}"
  | "--p" :: val :: rest =>
    match parseNatPow val with
    | some p => parseFlags rest { acc with
        lwrParams := { acc.lwrParams with p },
        pPrimeOpt := some p,
        hasLWRParams := true, hasParams := true }
    | none => .error s!"Invalid --p value: {val}"
  | "--offset" :: val :: rest =>
    if val.toLower == "floor" then
      parseFlags rest { acc with lwrParams := { acc.lwrParams with offset := 0 }, lwrOffsetExplicit := true, hasLWRParams := true }
    else if val.toLower == "nearest" then
      parseFlags rest { acc with lwrParams := { acc.lwrParams with offset := (acc.lwrParams.q / 2 : Int) }, lwrOffsetExplicit := false, hasLWRParams := true }
    else
      match val.toInt? with
      | some o => parseFlags rest { acc with lwrParams := { acc.lwrParams with offset := o }, lwrOffsetExplicit := true, hasLWRParams := true }
      | none =>
        match parseNatPow val with
        | some oNat => parseFlags rest { acc with lwrParams := { acc.lwrParams with offset := (oNat : Int) }, lwrOffsetExplicit := true, hasLWRParams := true }
        | none => .error s!"Invalid --offset value: {val}"
  | "--lwr-mode" :: val :: rest =>
    parseFlags rest { acc with lwrModeName := val.toLower }
  | "--psi" :: val :: rest =>
    match parseDist val with
    | some d => parseFlags rest { acc with lwrPsi := d }
    | none => .error s!"Invalid --psi distribution: {val}"
  | "--added-noise" :: val :: rest =>
    match parseDist val with
    | some d => parseFlags rest { acc with lwrParams := { acc.lwrParams with addedNoise := some d }, hasLWRParams := true }
    | none => .error s!"Invalid --added-noise distribution: {val}"
  | "--j" :: val :: rest =>
    match val.toNat? with
    | some j => parseFlags rest { acc with lwrJ := some j }
    | none => .error s!"Invalid --j value: {val}"
  | "--g" :: val :: rest =>
    match val.toNat? with
    | some g => parseFlags rest { acc with lwrG := g }
    | none => .error s!"Invalid --g value: {val}"
  | "--m" :: val :: rest =>
    if val == "oo" || val == "inf" then
      parseFlags rest { acc with
        params := { acc.params with m := none },
        lwrParams := { acc.lwrParams with m := none },
        ntruParams := { acc.ntruParams with m := 0 },
        sisParams := { acc.sisParams with m := none },
        lpnParams := { acc.lpnParams with m := 0 },
        hasParams := true, hasLWRParams := true, hasNTRUParams := true, hasSISParams := true, hasLPNParams := true }
    else
      match parseNatPow val with
      | some m => parseFlags rest { acc with
          params := { acc.params with m := some m },
          lwrParams := { acc.lwrParams with m := some m },
          ntruParams := { acc.ntruParams with m },
          sisParams := { acc.sisParams with m := some m },
          lpnParams := { acc.lpnParams with m },
          hasParams := true, hasLWRParams := true, hasNTRUParams := true, hasSISParams := true, hasLPNParams := true }
      | none => .error s!"Invalid --m value: {val}"
  | "--ring-degree" :: val :: rest =>
    match parseNatPow val with
    | some deg =>
      let p := acc.params
      let newN := if p.moduleRank > 0 then p.moduleRank * deg else p.n
      let lwr := acc.lwrParams
      let newLwrN := if lwr.moduleRank > 0 then lwr.moduleRank * deg else lwr.n
      parseFlags rest { acc with
        params := { p with ringDegree := deg, n := newN },
        lwrParams := { lwr with ringDegree := deg, n := newLwrN },
        hasParams := true, hasLWRParams := true }
    | none => .error s!"Invalid --ring-degree value: {val}"
  | "--module-rank" :: val :: rest =>
    match parseNatPow val with
    | some k =>
      let p := acc.params
      let newN := if p.ringDegree > 1 then k * p.ringDegree else p.n
      let lwr := acc.lwrParams
      let newLwrN := if lwr.ringDegree > 1 then k * lwr.ringDegree else lwr.n
      parseFlags rest { acc with
        params := { p with moduleRank := k, n := newN },
        lwrParams := { lwr with moduleRank := k, n := newLwrN },
        hasParams := true, hasLWRParams := true }
    | none => .error s!"Invalid --module-rank value: {val}"
  | "--rlwe" :: rest =>
    let p := acc.params
    let lwr := acc.lwrParams
    parseFlags rest { acc with
      params := { p with ringDegree := p.n, moduleRank := 1 },
      lwrParams := { lwr with ringDegree := lwr.n, moduleRank := 1 },
      hasParams := true, hasLWRParams := true }
  | "--grover" :: rest =>
    parseFlags rest { acc with grover := true }
  | "--small-secret-mod" :: val :: rest =>
    match parseNatPow val with
    | some pMod => parseFlags rest { acc with smallSecretMod := some pMod }
    | none => .error s!"Invalid --small-secret-mod value: {val}"
  | "--conductor" :: val :: rest =>
    match parseNatPow val with
    | some c => parseFlags rest { acc with
        conductor := some c,
        params := { acc.params with conductor := some c } }
    | none => .error s!"Invalid --conductor value: {val}"
  | "--galois-order" :: val :: rest =>
    match val.toNat? with
    | some g => parseFlags rest { acc with
        params := { acc.params with galoisOrder := g } }
    | none => .error s!"Invalid --galois-order value: {val}"
  | "--mem-cost-exp" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with memCostExp := r }
    | none => .error s!"Invalid --mem-cost-exp value: {val}"
  | "--linf-bound" :: val :: rest =>
    match parseNatPow val with
    | some s => parseFlags rest { acc with linfBound := some s }
    | none => .error s!"Invalid --linf-bound value: {val}"
  | "--d4f" :: rest =>
    parseFlags rest { acc with useD4f := true }
  | "--with-twostep" :: rest =>
    parseFlags rest { acc with withTwoStep := true }
  | "--with-ms-lsc" :: rest =>
    parseFlags rest { acc with withMSLSC := true }
  | "--with-primal-hybrid" :: rest =>
    parseFlags rest { acc with withPrimalHybrid := true }
  | "--plain" :: rest =>
    parseFlags rest { acc with plainHybrid := true }
  | "--unbounded" :: rest =>
    parseFlags rest { acc with unboundedCert := true }
  | "--tight" :: rest =>
    parseFlags rest { acc with tightSearch := true }
  | "--certify" :: rest =>
    parseFlags rest { acc with certifyParams := true }
  | "--qram" :: rest =>
    parseFlags rest { acc with qram := true }
  | "--no-qram" :: rest =>
    parseFlags rest { acc with qram := false }
  | "--perfect-hints" :: val :: rest =>
    match val.toNat? with
    | some k => parseFlags rest { acc with hints := { acc.hints with perfectHints := k } }
    | none => .error s!"Invalid --perfect-hints value: {val}"
  | "--modular-hints" :: val :: rest =>
    match val.splitOn ":" with
    | [kStr, mStr] =>
      match kStr.toNat?, parseNatPow mStr with
      | some k, some m => parseFlags rest { acc with hints := { acc.hints with modularHints := k, modularHintMod := m } }
      | _, _ => .error s!"Invalid --modular-hints value: {val}"
    | _ => .error s!"Invalid --modular-hints format (expected <k>:<M>): {val}"
  | "--approx-hints" :: val :: rest =>
    match val.splitOn ":" with
    | [kStr, sStr] =>
      match kStr.toNat?, parseRatStr sStr with
      | some k, some s => parseFlags rest { acc with hints := { acc.hints with approxHints := k, approxHintSigma := s } }
      | _, _ => .error s!"Invalid --approx-hints value: {val}"
    | _ => .error s!"Invalid --approx-hints format (expected <k>:<sigma>): {val}"
  | "--ineq-hints" :: val :: rest =>
    match val.splitOn ":" with
    | [kStr] =>
      match kStr.toNat? with
      | some k => parseFlags rest { acc with hints := { acc.hints with ineqHints := k } }
      | none => .error s!"Invalid --ineq-hints value: {val}"
    | [kStr, aStr] =>
      match kStr.toNat?, parseRatStr aStr with
      | some k, some a => parseFlags rest { acc with hints := { acc.hints with ineqHints := k, ineqThreshold := a } }
      | _, _ => .error s!"Invalid --ineq-hints value: {val}"
    | [kStr, aStr, pStr] =>
      match kStr.toNat?, parseRatStr aStr, parseRatStr pStr with
      | some k, some a, some pr =>
        parseFlags rest { acc with hints := { acc.hints with ineqHints := k, ineqThreshold := a, ineqCorrectProb := pr } }
      | _, _, _ => .error s!"Invalid --ineq-hints value: {val}"
    | _ => .error s!"Invalid --ineq-hints format (expected <k>[:<alpha>[:<p>]]): {val}"
  | "--fault-prob" :: val :: rest =>
    match parseRatStr val with
    | some f => parseFlags rest { acc with faultProb := some f }
    | none => .error s!"Invalid --fault-prob value: {val}"
  | "--short-vec-hints" :: val :: rest =>
    match val.toNat? with
    | some k => parseFlags rest { acc with hints := { acc.hints with shortVecHints := k } }
    | none => .error s!"Invalid --short-vec-hints value: {val}"
  | "--fused-shift" :: val :: rest =>
    match val.splitOn ":" with
    | [cStr, v2Str] =>
      match parseRatStr cStr, parseRatStr v2Str with
      | some c, some v2 =>
        parseFlags rest { acc with hints := { acc.hints with fusedEllipsoidShift := c, fusedEllipsoidVarRatio := v2 } }
      | _, _ => .error s!"Invalid --fused-shift value: {val}"
    | _ => .error s!"Invalid --fused-shift format (expected <c>:<v2>, e.g., 1.2:0.5): {val}"
  | "--log2-targets" :: val :: rest =>
    match parseRatStr val with
    | some t => parseFlags rest { acc with log2Targets := t }
    | none => .error s!"Invalid --log2-targets value (expected log₂(T), e.g., 40): {val}"
  | "--xs" :: val :: rest =>
    match parseDist val with
    | some d => parseFlags rest { acc with
        params := { acc.params with xs := d },
        lwrParams := { acc.lwrParams with xs := some d },
        ntruParams := { acc.ntruParams with xs := d },
        hasParams := true, hasLWRParams := true, hasNTRUParams := true }
    | none => .error s!"Invalid --xs distribution: {val}"
  | "--xe" :: val :: rest =>
    match parseDist val with
    | some d => parseFlags rest { acc with
        params := { acc.params with xe := d },
        ntruParams := { acc.ntruParams with xe := d },
        hasParams := true, hasNTRUParams := true }
    | none => .error s!"Invalid --xe distribution: {val}"
  | "--ntru-type" :: val :: rest =>
    match parseNTRUType val with
    | some t => parseFlags rest { acc with
        ntruParams := { acc.ntruParams with ntruType := t },
        hasNTRUParams := true }
    | none => .error s!"Invalid --ntru-type value (expected matrix|circulant|fixed): {val}"
  | "--sis-bound" :: val :: rest | "--length-bound" :: val :: rest =>
    let parsed : Option Rat := parseRatStr val <|> (parseNatPow val).map (fun n => (n : Rat))
    match parsed with
    | some b => parseFlags rest { acc with
        sisParams := { acc.sisParams with lengthBound := b },
        hasSISParams := true }
    | none => .error s!"Invalid --sis-bound value: {val}"
  | "--norm" :: val :: rest =>
    match parseSISNorm val with
    | some nrm => parseFlags rest { acc with
        sisParams := { acc.sisParams with norm := nrm },
        hasSISParams := true }
    | none => .error s!"Invalid --norm value (expected 2|l2|oo|inf|linf): {val}"
  | "--provable" :: rest =>
    parseFlags rest { acc with provableCert := true }
  | "--lgsa" :: rest =>
    parseFlags rest { acc with useLGSA := true }
  | "--with-mitm" :: rest =>
    parseFlags rest { acc with withMITM := true }
  | "--mitm-hybrid" :: rest =>
    parseFlags rest { acc with ntruMitmHybrid := true }
  | "--with-babai" :: rest =>
    parseFlags rest { acc with ntruWithBabai := true }
  | "--with-wagner" :: rest =>
    parseFlags rest { acc with withWagner := true }
  | "--with-split-sieve" :: rest =>
    parseFlags rest { acc with withSplitSieve := true }
  | "--no-d4f" :: rest =>
    parseFlags rest { acc with noD4f := true }
  | "--unbounded-m" :: rest =>
    parseFlags rest { acc with unboundedM := true }
  | "--exact-lift" :: rest =>
    parseFlags rest { acc with exactLift := true }
  | "--model" :: val :: rest =>
    match parseModel val with
    | some m => parseFlags rest { acc with model := m, explicitModel := true }
    | none => .error s!"Unknown cost model: {val}"
  | "--simulator" :: val :: rest =>
    match parseSimulator val with
    | some s =>
      let sEff := match s, acc.simJump with
        | .pnjBkz _, some j => .pnjBkz j
        | _, _ => s
      parseFlags rest { acc with simulator := sEff, explicitSim := true }
    | none => .error s!"Unknown simulator: {val}"
  | "--jump" :: val :: rest =>
    match val.toNat? with
    | some j =>
      let simEff := match acc.simulator with
        | .pnjBkz _ => .pnjBkz j
        | other => other
      parseFlags rest { acc with simJump := some j, simulator := simEff }
    | none => .error s!"Invalid --jump value: {val}"
  | "--d" :: val :: rest =>
    match parseNatPow val with
    | some d => parseFlags rest { acc with simD := some d, hasParams := true }
    | none => .error s!"Invalid --d value: {val}"
  | "--beta" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with
        simBeta := val.toNat?,
        cheapBetaOpt := some r,
        hasParams := true }
    | none => .error s!"Invalid --beta value: {val}"
  | "--xi" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with simXi := r, hasParams := true }
    | none => .error s!"Invalid --xi value: {val}"
  | "--tau" :: val :: rest =>
    if val == "none" || val == "false" || val == "0" then
      parseFlags rest { acc with simTau := none, hasParams := true }
    else
      match parseRatStr val with
      | some r => parseFlags rest { acc with
          simTau := some r,
          lpnParams := { acc.lpnParams with noise := .bernoulli r },
          hasParams := true, hasLPNParams := true }
      | none => .error s!"Invalid --tau value: {val}"
  | "--dual" :: rest =>
    parseFlags rest { acc with simDual := true, lpnParams := { acc.lpnParams with form := .dual } }
  | "--lpn-mod" :: val :: rest =>
    match parseLPNModulus val with
    | some m => parseFlags rest { acc with lpnParams := { acc.lpnParams with modulus := m }, lpnModExplicit := true, hasLPNParams := true }
    | none => .error s!"Invalid --lpn-mod value (expected f2|fp:<p>|z2k:<bits>|zq:<q>): {val}"
  | "--lpn-noise" :: val :: rest =>
    match parseLPNNoise val with
    | some n => parseFlags rest { acc with lpnParams := { acc.lpnParams with noise := n }, hasLPNParams := true }
    | none => .error s!"Invalid --lpn-noise value (expected bern:<r>|exact:<t>|regular:<t>): {val}"
  | "--lpn-form" :: val :: rest =>
    match parseLPNForm val with
    | some f => parseFlags rest { acc with lpnParams := { acc.lpnParams with form := f }, hasLPNParams := true }
    | none => .error s!"Invalid --lpn-form value (expected primal|dual): {val}"
  | "--weight" :: val :: rest =>
    match val.toNat? with
    | some t =>
      let ns := if acc.lpnRegularFlag then LPN.LPNNoiseModel.regularWeight t else LPN.LPNNoiseModel.exactWeight t
      parseFlags rest { acc with lpnParams := { acc.lpnParams with noise := ns }, hasLPNParams := true }
    | none => .error s!"Invalid --weight value: {val}"
  | "--regular" :: rest =>
    let newNoise := match acc.lpnParams.noise with
      | .exactWeight t => LPN.LPNNoiseModel.regularWeight t
      | other => other
    parseFlags rest { acc with lpnRegularFlag := true, lpnParams := { acc.lpnParams with noise := newNoise }, hasLPNParams := true }
  | "--prec" :: val :: rest =>
    match val.toNat? with
    | some p => parseFlags rest { acc with certPrecOpt := some p }
    | none => .error s!"Invalid --prec value: {val}"
  | "--no-sd2" :: rest =>
    parseFlags rest { acc with lpnNoSD2 := true }
  | "--no-isd" :: rest =>
    parseFlags rest { acc with lpnNoISD := true }
  | "--no-bkw" :: rest =>
    parseFlags rest { acc with lpnNoBKW := true }
  | "--no-prange" :: rest =>
    parseFlags rest { acc with lpnNoPrange := true }
  | "--no-info" :: rest =>
    parseFlags rest { acc with lpnNoInfo := true }
  | "--with-covering-bkw" :: rest =>
    parseFlags rest { acc with lpnWithCoveringBKW := true }
  | "--with-rep-safe" :: rest =>
    parseFlags rest { acc with lpnWithRepSafe := true }
  | "--ell-max" :: val :: rest =>
    match val.toNat? with
    | some e => parseFlags rest { acc with lpnEllMax := e }
    | none => .error s!"Invalid --ell-max value: {val}"
  | "--tail-bits" :: val :: rest =>
    match parseRatStr val with
    | some b => parseFlags rest { acc with lpnTailBitsOpt := some b }
    | none => .error s!"Invalid --tail-bits value: {val}"
  | "--weight-floor" :: val :: rest =>
    match val.toNat? with
    | some t0 => parseFlags rest { acc with lpnWeightFloorOpt := some t0 }
    | none => .error s!"Invalid --weight-floor value: {val}"
  | "--log2-kl" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with log2KLOpt := some r, hasParams := true }
    | none => .error s!"Invalid --log2-kl value: {val}"
  | "--rho" :: val :: rest =>
    match parseNatPow val with
    | some r => parseFlags rest { acc with rhoOpt := some r, hasParams := true }
    | none => .error s!"Invalid --rho value: {val}"
  | "--k-leaks" :: val :: rest =>
    match val.toNat? with
    | some k => parseFlags rest { acc with kLeaksOpt := some k, hasParams := true }
    | none => .error s!"Invalid --k-leaks value: {val}"
  | "--r" :: val :: rest =>
    match parseNatPow val with
    | some r => parseFlags rest { acc with rDualOpt := some r, hasParams := true }
    | none => .error s!"Invalid --r value: {val}"
  | "--e" :: val :: rest =>
    match val.toNat? with
    | some e => parseFlags rest { acc with eExpOpt := some e, hasParams := true }
    | none => .error s!"Invalid --e value: {val}"
  | "--t" :: val :: rest =>
    match parseNatPow val with
    | some t => parseFlags rest { acc with tWeightOpt := some t, hasParams := true }
    | none => .error s!"Invalid --t value: {val}"
  | "--block-len" :: val :: rest =>
    match parseNatPow val with
    | some b => parseFlags rest { acc with blockLenOpt := some b, hasParams := true }
    | none => .error s!"Invalid --block-len value: {val}"
  | "--alpha" :: val :: rest =>
    match val.toNat? with
    | some a => parseFlags rest { acc with alphaOpt := some a, hasParams := true }
    | none => .error s!"Invalid --alpha value: {val}"
  | "--field" :: rest =>
    parseFlags rest { acc with exactToRegField := true }
  | "--hedged" :: rest =>
    parseFlags rest { acc with hybridHedged := true }
  | "--w-bits" :: val :: rest =>
    match val.toNat? with
    | some w => parseFlags rest { acc with hybridWBitsOpt := some w }
    | none => .error s!"Invalid --w-bits value: {val}"
  | "--lwe-bits" :: val :: rest =>
    match parseRatStr val with
    | some b => parseFlags rest { acc with lweBitsOpt := some b, hasParams := true }
    | none => .error s!"Invalid --lwe-bits value: {val}"
  | "--lpn-bits" :: val :: rest =>
    match parseRatStr val with
    | some b => parseFlags rest { acc with lpnBitsOpt := some b, hasLPNParams := true }
    | none => .error s!"Invalid --lpn-bits value: {val}"
  | "--k-bits" :: val :: rest =>
    match val.toNat? with
    | some k => parseFlags rest { acc with kBitsOpt := some k, hasParams := true }
    | none => .error s!"Invalid --k-bits value: {val}"
  | "--lwe-scheme" :: val :: rest =>
    match lookupScheme val with
    | some p => parseFlags rest { acc with hybridLWEScheme := some p, params := p, hasParams := true }
    | none => .error s!"Unknown --lwe-scheme '{val}'. Run `list-schemes`."
  | "--lpn-scheme" :: val :: rest =>
    match LPN.lookupPreset val with
    | some lp => parseFlags rest { acc with hybridLPNScheme := some lp, lpnParams := lp, hasLPNParams := true }
    | none => .error s!"Unknown --lpn-scheme '{val}'. Run `list-lpn-schemes`."
  | "--src-bits" :: val :: rest =>
    match parseRatStr val with
    | some b => parseFlags rest { acc with srcBitsOpt := some b, hasParams := true }
    | none => .error s!"Invalid --src-bits value: {val}"
  | "--nu" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with nuOpt := some r, hasParams := true }
    | none => .error s!"Invalid --nu value: {val}"
  | "--sigma" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with sigmaOpt := some r, hasParams := true }
    | none => .error s!"Invalid --sigma value: {val}"
  | "--tail-bound" :: val :: rest =>
    match val.toNat? with
    | some b => parseFlags rest { acc with tailBoundOpt := some b, hasParams := true }
    | none => .error s!"Invalid --tail-bound value: {val}"
  | "--L" :: val :: rest | "--l" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with cheapLOpt := some r, hasParams := true }
    | none => .error s!"Invalid --L value: {val}"
  | "--theta" :: val :: rest =>
    match parseRatStr val with
    | some r => parseFlags rest { acc with cheapThetaOpt := some r, hasParams := true }
    | none => .error s!"Invalid --theta value: {val}"
  | "--with-hybrid" :: rest =>
    parseFlags rest { acc with withHybrid := true }
  | "--quantum" :: rest =>
    let newModel := if acc.model == .MATZOV then RedCostModel.ChaLoy21 else acc.model
    parseFlags rest { acc with quantum := true, model := newModel, grover := true }
  | "--json" :: rest =>
    parseFlags rest { acc with jsonOutput := true }
  | "--max-mem" :: val :: rest =>
    match parseRatStr val with
    | some mm => parseFlags rest { acc with maxMem := some mm }
    | none => .error s!"Invalid --max-mem value: {val}"
  | "--max-qram" :: val :: rest =>
    match parseRatStr val with
    | some mq => parseFlags rest { acc with maxQram := some mq }
    | none => .error s!"Invalid --max-qram value: {val}"
  | "--max-depth" :: val :: rest =>
    match val.toNat? with
    | some md =>
      let newModel := match acc.model with | .QEnum _ => RedCostModel.QEnum (some md) | m => m
      parseFlags rest { acc with maxDepthLog2 := some md, model := newModel }
    | none => .error s!"Invalid --max-depth value: {val}"
  | "--poly-const" :: val :: rest =>
    match val.toInt? with
    | some b => parseFlags rest { acc with polyConstB := b }
    | none => .error s!"Invalid --poly-const value: {val}"
  | "--eval-root" :: val :: rest =>
    match val.toInt? with
    | some a => parseFlags rest { acc with evalRoot := some a }
    | none => .error s!"Invalid --eval-root value: {val}"
  | "--renyi-prec" :: val :: rest =>
    match val.toNat? with
    | some b => parseFlags rest { acc with renyiPrec := some b }
    | none => .error s!"Invalid --renyi-prec value: {val}"
  | "--general" :: rest =>
    parseFlags rest { acc with generalDual := true }
  | "--classic" :: rest =>
    parseFlags rest { acc with classicDual := true }
  | "--renyi" :: rest =>
    parseFlags rest { acc with renyiLwr := true }
  | "--matrix-sparsity" :: val :: rest =>
    match val.toNat? with
    | some k => parseFlags rest { acc with params := { acc.params with matrixSparsity := some k }, hasParams := true }
    | none => .error s!"Invalid --matrix-sparsity value: {val}"
  | "--targets" :: val :: rest =>
    match val.splitOn "^" with
    | ["2", expStr] =>
      match expStr.toNat? with
      | some e =>
        let tNat := if e ≤ 60 then 2 ^ e else 2 ^ 60
        parseFlags rest { acc with params := { acc.params with numTargets := max 1 tNat }, log2Targets := (e : Rat), hasParams := true }
      | none => .error s!"Invalid --targets value: {val}"
    | _ =>
      match parseNatPow val with
      | some t =>
        let l2t := (Interval.log2 (Interval.ofNat (max 1 t)) 16).mid
        parseFlags rest { acc with params := { acc.params with numTargets := max 1 t }, log2Targets := l2t, hasParams := true }
      | none => .error s!"Invalid --targets value: {val}"
  | "--max-svp" :: val :: rest =>
    match val.toNat? with
    | some ms => parseFlags rest { acc with maxSvp := some ms }
    | none => .error s!"Invalid --max-svp value: {val}"
  | "--bits" :: val :: rest =>
    match parseRatStr val with
    | some b => parseFlags rest { acc with targetBits := some b }
    | none => .error s!"Invalid --bits value: {val}"
  | "--max-beta" :: val :: rest =>
    match val.toNat? with
    | some mb => parseFlags rest { acc with maxBeta := some mb }
    | none => .error s!"Invalid --max-beta value: {val}"
  | "--emit-cert" :: path :: rest =>
    parseFlags rest { acc with emitCertPath := some path }
  | tok :: rest =>
    if tok.startsWith "--" then
      .error s!"Unknown or incomplete option: {tok}"
    else
      let optNTRU := NTRU.lookupPreset tok
      let optSIS := SIS.lookupPreset tok
      let optLWR := lookupLWRScheme tok
      let optLWE := lookupScheme tok
      let optLPN := LPN.lookupPreset tok
      if optNTRU.isNone && optSIS.isNone && optLWR.isNone && optLWE.isNone && optLPN.isNone then
        .error s!"Unknown scheme '{tok}'. Run `list-schemes`, `list-lwr-schemes`, `list-ntru-schemes`, `list-sis-schemes`, or `list-lpn-schemes`."
      else
        let acc1 := match optNTRU with
          | some np => { acc with ntruParams := np, hasNTRUParams := true }
          | none => acc
        let acc2 := match optSIS with
          | some sp => { acc1 with sisParams := sp, hasSISParams := true }
          | none => acc1
        let acc3 := match optLWR with
          | some lp => { acc2 with lwrParams := lp, hasLWRParams := true }
          | none => acc2
        let acc4 := match optLWE with
          | some p => { acc3 with params := p, hasParams := true }
          | none => acc3
        let acc5 := match optLPN with
          | some p => { acc4 with lpnParams := p, hasLPNParams := true, lpnModExplicit := true }
          | none => acc4
        parseFlags rest acc5

private def ringMeta (p : LWEParams) : String :=
  if p.ringDegree > 1 then
    if p.moduleRank ≤ 1 then s!", RLWE N={p.ringDegree}"
    else s!", MLWE {p.moduleRank}×{p.ringDegree}"
  else ""

private def printReport (r : EstimateReport) : IO Unit := do
  let mStr := match r.params.m with
    | none => "+∞"
    | some m => toString m
  IO.println s!"LWE Instance : {if r.params.tag.isEmpty then "custom" else r.params.tag} (n={r.params.n}, q={r.params.q}, m={mStr}{ringMeta r.params})"
  IO.println s!"Mode / Model : {r.mode} / {r.costModel.name} (GSA, certified rational intervals)"
  for a in r.attacks do
    IO.println s!"  {EstimateReport.formatSummary a}"
  match r.minRopLog2 with
  | none => IO.println "Minimum cost : ∞ (no finite attack found)"
  | some best =>
    IO.println s!"Minimum cost : ≈2^{Interval.formatRat best.mid 1} [2^{Interval.formatRat best.lo 2}, 2^{Interval.formatRat best.hi 2}]"

private def jsonEscape (s : String) : String :=
  s.replace "\\" "\\\\" |>.replace "\"" "\\\"" |>.replace "\n" "\\n"

private def attackToJson (a : AttackSummary) : String :=
  let ropFields :=
    if a.found then
      s!"\"rop_mid\": {Interval.formatRat a.ropLog2.mid 4}, \"rop_lo\": {Interval.formatRat a.ropLog2.lo 4}, \"rop_hi\": {Interval.formatRat a.ropLog2.hi 4}"
    else
      "\"rop_mid\": null, \"rop_lo\": null, \"rop_hi\": null"
  let memField := match a.memLog2 with
    | none => "\"mem_mid\": null"
    | some m => s!"\"mem_mid\": {Interval.formatRat m.mid 4}"
  let certField := match a.certifiedLowerBoundLog2 with
    | none => "\"cert_lb\": null"
    | some lb => s!"\"cert_lb\": {Interval.formatRat lb 4}"
  "{" ++ s!"\"name\": \"{jsonEscape a.name}\", \"found\": {a.found}, {ropFields}, {memField}, {certField}, \"details\": \"{jsonEscape a.details}\"" ++ "}"

private def reportToJson (r : EstimateReport) : String :=
  let mJson := match r.params.m with | none => "null" | some m => toString m
  let atksJson := String.intercalate ", " (r.attacks.map attackToJson)
  let minJson := match r.minRopLog2 with
    | none => "\"min_rop_mid\": null, \"min_rop_lo\": null, \"min_rop_hi\": null"
    | some b => s!"\"min_rop_mid\": {Interval.formatRat b.mid 4}, \"min_rop_lo\": {Interval.formatRat b.lo 4}, \"min_rop_hi\": {Interval.formatRat b.hi 4}"
  "{" ++ s!"\"tag\": \"{jsonEscape r.params.tag}\", \"n\": {r.params.n}, \"q\": {r.params.q}, \"m\": {mJson}, \"ringDegree\": {r.params.ringDegree}, \"moduleRank\": {r.params.moduleRank}, \"mode\": \"{jsonEscape r.mode}\", \"model\": \"{jsonEscape r.costModel.name}\", {minJson}, \"attacks\": [{atksJson}]" ++ "}"

private def lwrReportToJson (r : LWREstimateReport) : String :=
  let lwr := r.reduction.targetLWR
  let mJson := match lwr.m with | none => "null" | some m => toString m
  let sfJson := match r.reduction.statFloorBits with
    | none => "null"
    | some sf => Interval.formatRat sf.mid 4
  let secJson := match r.lwrSecurityBits with
    | none => "\"lwr_sec_mid\": null, \"lwr_sec_lo\": null, \"lwr_sec_hi\": null"
    | some s => s!"\"lwr_sec_mid\": {Interval.formatRat s.mid 4}, \"lwr_sec_lo\": {Interval.formatRat s.lo 4}, \"lwr_sec_hi\": {Interval.formatRat s.hi 4}"
  let srcJson := match r.sourceReport with
    | none => "null"
    | some rep => reportToJson rep
  "{" ++ s!"\"tag\": \"{jsonEscape lwr.tag}\", \"n\": {lwr.n}, \"q\": {lwr.q}, \"p\": {lwr.p}, \"offset\": {lwr.offset}, \"m\": {mJson}, \"ringDegree\": {lwr.ringDegree}, \"moduleRank\": {lwr.moduleRank}, \"valid\": {r.reduction.valid}, \"theorem\": \"{jsonEscape r.reduction.theoremName}\", \"unknowns_lost\": {r.reduction.unknownsLost}, \"eps_exp\": {Interval.formatRat r.reduction.epsExponent 4}, \"mult_loss_bits\": {Interval.formatRat r.reduction.multLossLog2.mid 4}, \"stat_floor_bits\": {sfJson}, {secJson}, \"source_lwe\": {srcJson}" ++ "}"

private def parseLWRMode (opts : ParsedOpts) : Except String LWR.ReductionMode :=
  match opts.lwrModeName with
  | "one-unknown" | "thm3.4" | "rounding" => .ok .oneUnknown
  | "module-one-unknown" | "mlwr" | "ring-one-unknown" => .ok .moduleOneUnknown
  | "short-secret" | "thm5.2" | "exchange" => .ok (.shortSecret opts.lwrG)
  | "few-more" | "prop6.1" => .ok (.fewMoreUnknowns opts.lwrPsi opts.lwrJ)
  | "same-dim" | "same-dim-a" | "thm6.2" | "thm6.2a" => .ok (.sameDimension opts.lwrPsi false)
  | "same-dim-b" | "thm6.2b" => .ok (.sameDimension opts.lwrPsi true)
  | "heuristic" | "direct" => .ok .heuristicDirect
  | other => .error s!"Unknown --lwr-mode '{other}'. Valid: one-unknown, module-one-unknown, short-secret, few-more, same-dim, same-dim-b, heuristic."

private def printLWRReport (r : LWREstimateReport) : IO Unit := do
  let lwr := r.reduction.targetLWR
  let mStr := match lwr.m with | none => "+∞" | some m => toString m
  let structStr :=
    if lwr.ringDegree > 1 then
      if lwr.moduleRank ≤ 1 then s!", RLWR N={lwr.ringDegree}"
      else s!", MLWR {lwr.moduleRank}×{lwr.ringDegree}"
    else ""
  IO.println s!"LWR Instance : {if lwr.tag.isEmpty then "custom" else lwr.tag} (n={lwr.n}, q={lwr.q}, p={lwr.p}, o={lwr.offset}, m={mStr}{structStr})"
  IO.println s!"Reduction    : {r.reduction.theoremName}"
  if !r.reduction.valid then
    IO.println "Status       : INVALID REDUCTION PRECONDITIONS"
    return
  let sfStr := match r.reduction.statFloorBits with
    | none => "∞ (no statistical loss)"
    | some sf => s!"{Interval.formatRat sf.mid 2} bits [{Interval.formatRat sf.lo 2}, {Interval.formatRat sf.hi 2}]"
  IO.println s!"Loss Budget  : unknowns_lost={r.reduction.unknownsLost}, eps_exp={Interval.formatRat r.reduction.epsExponent 2}, mult_loss={Interval.formatRat r.reduction.multLossLog2.mid 2} bits, stat_floor={sfStr}, steps≈2^{Interval.formatRat r.reduction.stepsLog2.mid 1}"
  match r.reduction.warning with
  | some w => IO.println s!"{w}"
  | none => pure ()
  match r.sourceReport with
  | none => pure ()
  | some rep =>
    IO.println "--- Reduced Source LWE Estimate ---"
    printReport rep
  match r.lwrSecurityBits with
  | none => IO.println "Implied LWR  : ∞ (no finite attack found on source LWE)"
  | some sec =>
    IO.println s!"Implied LWR  : ≈2^{Interval.formatRat sec.mid 1} [2^{Interval.formatRat sec.lo 2}, 2^{Interval.formatRat sec.hi 2}]"

private def ntruAttackToJson (a : NTRU.NTRUAttackSummary) : String :=
  let ropFields :=
    if a.found then
      s!"\"rop_mid\": {Interval.formatRat a.ropLog2.mid 4}, \"rop_lo\": {Interval.formatRat a.ropLog2.lo 4}, \"rop_hi\": {Interval.formatRat a.ropLog2.hi 4}"
    else
      "\"rop_mid\": null, \"rop_lo\": null, \"rop_hi\": null"
  "{" ++ s!"\"name\": \"{jsonEscape a.name}\", \"found\": {a.found}, {ropFields}, \"details\": \"{jsonEscape a.details}\"" ++ "}"

private def ntruReportToJson (r : NTRU.NTRUEstimateReport) : String :=
  let atksJson := String.intercalate ", " (r.attacks.map ntruAttackToJson)
  let minJson := match r.minRopLog2 with
    | none => "\"min_rop_mid\": null, \"min_rop_lo\": null, \"min_rop_hi\": null"
    | some b => s!"\"min_rop_mid\": {Interval.formatRat b.mid 4}, \"min_rop_lo\": {Interval.formatRat b.lo 4}, \"min_rop_hi\": {Interval.formatRat b.hi 4}"
  "{" ++ s!"\"tag\": \"{jsonEscape r.params.tag}\", \"n\": {r.params.n}, \"q\": {r.params.q}, \"ntruType\": \"{r.params.ntruType.name}\", \"mode\": \"{jsonEscape r.mode}\", \"model\": \"{jsonEscape r.costModel.name}\", \"simulator\": \"{jsonEscape r.sim.name}\", {minJson}, \"attacks\": [{atksJson}]" ++ "}"

private def printNTRUReport (r : NTRU.NTRUEstimateReport) : IO Unit := do
  IO.println s!"NTRU Instance: {if r.params.tag.isEmpty then "custom" else r.params.tag} (n={r.params.n}, q={r.params.q}, type={r.params.ntruType.name})"
  IO.println s!"Mode / Model : {r.mode} / {r.costModel.name} ({r.sim.name})"
  for a in r.attacks do
    IO.println s!"  {NTRU.NTRUEstimateReport.formatSummary a}"
  match r.minRopLog2 with
  | none => IO.println "Minimum cost : ∞ (no finite attack found)"
  | some best =>
    IO.println s!"Minimum cost : ≈2^{Interval.formatRat best.mid 1} [2^{Interval.formatRat best.lo 2}, 2^{Interval.formatRat best.hi 2}]"

private def summarizeSISEuclidean (r : SIS.SISEuclideanResult) : AttackSummary :=
  { name := "sis_euclidean"
  , found := r.found
  , ropLog2 := r.ropLog2
  , details := s!"red: ≈2^{Interval.formatRat r.redLog2.mid 1}, δ: {Interval.formatRat r.delta.mid 6}, β: {r.beta}, d: {r.d}" }

private def summarizeSISInfinity (r : SIS.SISInfinityResult) : AttackSummary :=
  { name := "sis_infinity"
  , found := r.found
  , ropLog2 := r.ropLog2
  , details := s!"red: ≈2^{Interval.formatRat r.redLog2.mid 1}, sieve: ≈2^{Interval.formatRat r.sieveLog2.mid 1}, β: {r.beta}, η: {r.eta}, ζ: {r.zeta}, d: {r.d}, prob: ≈2^{Interval.formatRat r.probLog2.mid 1}, ↻: ≈2^{Interval.formatRat r.repeatLog2.mid 1}" }

private def summarizeSISLargeNorm (r : SIS.SISLargeNormResult) : AttackSummary :=
  { name := "sis_large_norm"
  , found := r.found
  , ropLog2 := r.ropLog2
  , details := s!"red: ≈2^{Interval.formatRat r.redLog2.mid 1}, sieve: ≈2^{Interval.formatRat r.sieveLog2.mid 1}, β: {r.beta}, η: {r.eta}, ℓ: {r.ell}, d: {r.d}, prob: ≈2^{Interval.formatRat r.probLog2.mid 1}, ↻: ≈2^{Interval.formatRat r.repeatLog2.mid 1}" }

private def sisSummaryAttacks (s : SIS.SISEstimateSummary) : List AttackSummary :=
  let eucName := if s.quantumMode then "qsis_euclidean" else "sis_euclidean"
  let infName := if s.quantumMode then "qsis_infinity" else "sis_infinity"
  let infLGSAName := if s.quantumMode then "qsis_infinity_lgsa" else "sis_infinity_lgsa"
  let lnName := if s.quantumMode then "qsis_large_norm" else "sis_large_norm"
  let ssName := if s.quantumMode then "qsplit_sieve" else "split_sieve"
  let wgName := if s.quantumMode then "qwagner_sis" else "wagner_sis"
  let infLGSAList :=
    match s.infinityLGSA, s.infinity with
    | some rL, some r0 =>
      if rL.beta == r0.beta && rL.d == r0.d && rL.zeta == r0.zeta && rL.ropLog2 == r0.ropLog2 then []
      else [{ summarizeSISInfinity rL with name := infLGSAName }]
    | some rL, none => [{ summarizeSISInfinity rL with name := infLGSAName }]
    | none, _ => []
  (match s.euclidean with | some r => [{ summarizeSISEuclidean r with name := eucName }] | none => []) ++
  (match s.tightEuclideanSubSieve with | some r => [{ summarizeSISEuclidean r with name := "sis_euclidean(SubSieve)" }] | none => []) ++
  (match s.tightEuclideanG6K with | some r => [{ summarizeSISEuclidean r with name := "sis_euclidean(G6K)" }] | none => []) ++
  (match s.infinity with | some r => [{ summarizeSISInfinity r with name := infName }] | none => []) ++
  infLGSAList ++
  (match s.largeNorm with | some r => [{ summarizeSISLargeNorm r with name := lnName }] | none => []) ++
  (match s.splitSieve with | some r => [{ summarizeSplitSieve r with name := ssName }] | none => []) ++
  (match s.wagnerSIS with | some r => [{ summarizeWagnerSIS r with name := wgName }] | none => [])

private def sisSummaryToJson (s : SIS.SISEstimateSummary) (mode : String) (model : RedCostModel)
    (shape : SIS.SISShapeModel) : String :=
  let normStr := match s.params.norm with | .l2 => "2" | .linf => "oo"
  let atksJson := String.intercalate ", " ((sisSummaryAttacks s).map attackToJson)
  let bestJson := match s.bestRopLog2 with
    | none => "\"min_rop_mid\": null, \"min_rop_lo\": null, \"min_rop_hi\": null"
    | some b => s!"\"min_rop_mid\": {Interval.formatRat b.mid 4}, \"min_rop_lo\": {Interval.formatRat b.lo 4}, \"min_rop_hi\": {Interval.formatRat b.hi 4}"
  "{" ++ s!"\"tag\": \"{jsonEscape s.params.tag}\", \"n\": {s.params.n}, \"q\": {s.params.q}, \"m\": {s.params.effectiveM}, \"length_bound\": {Interval.formatRat s.params.lengthBound 4}, \"norm\": \"{normStr}\", \"mode\": \"{jsonEscape mode}\", \"quantum\": {s.quantumMode}, \"model\": \"{jsonEscape model.name}\", \"shape\": \"{shape.name}\", \"best_attack\": \"{jsonEscape s.bestAttack}\", {bestJson}, \"attacks\": [{atksJson}]" ++ "}"

private def printSISSummary (s : SIS.SISEstimateSummary) (mode : String) (model : RedCostModel)
    (shape : SIS.SISShapeModel) : IO Unit := do
  let normStr := match s.params.norm with | .l2 => "ℓ₂" | .linf => "ℓ_∞"
  IO.println s!"SIS Instance : {if s.params.tag.isEmpty then "custom" else s.params.tag} (n={s.params.n}, q={s.params.q}, m={s.params.effectiveM}, β_len={Interval.formatRat s.params.lengthBound 2}, norm={normStr})"
  IO.println s!"Mode / Model : {mode} / {model.name} ({shape.name})"
  for a in sisSummaryAttacks s do
    IO.println s!"  {EstimateReport.formatSummary a}"
  match s.bestRopLog2 with
  | none => IO.println "Minimum cost : ∞ (no finite attack found)"
  | some best =>
    IO.println s!"Minimum cost : ≈2^{Interval.formatRat best.mid 1} [2^{Interval.formatRat best.lo 2}, 2^{Interval.formatRat best.hi 2}] ({s.bestAttack})"

private def summarizeLPNAttack (a : LPN.LPNAttackResult) : AttackSummary :=
  let memTag := match a.memLog2 with
    | none => ""
    | some m => s!", mem: ≈2^{Interval.formatRat m.mid 1}"
  let sampTag := match a.samplesLog2 with
    | none => ""
    | some sm => s!", samples: ≈2^{Interval.formatRat sm.mid 1}"
  { name := a.name
  , found := a.found
  , ropLog2 := a.ropLog2
  , memLog2 := a.memLog2
  , details := s!"{a.details}{memTag}{sampTag}" }

private def lpnSummaryToJson (s : LPN.LPNEstimateSummary) : String :=
  let atksJson := String.intercalate ", " (s.attacks.map fun a => attackToJson (summarizeLPNAttack a))
  let bestJson := match s.bestRopLog2 with
    | none => "\"min_rop_mid\": null, \"min_rop_lo\": null, \"min_rop_hi\": null"
    | some b => s!"\"min_rop_mid\": {Interval.formatRat b.mid 4}, \"min_rop_lo\": {Interval.formatRat b.lo 4}, \"min_rop_hi\": {Interval.formatRat b.hi 4}"
  let mJson := if s.params.m == 0 then "null" else toString s.params.m
  "{" ++ s!"\"tag\": \"{jsonEscape s.params.tag}\", \"n\": {s.params.n}, \"m\": {mJson}, \"modulus\": \"{jsonEscape s.params.modulus.name}\", \"noise\": \"{jsonEscape s.params.noise.name}\", \"form\": \"{s.params.form.name}\", \"mode\": \"{jsonEscape s.mode}\", \"quantum\": {s.quantumMode}, \"best_attack\": \"{jsonEscape s.bestAttack}\", {bestJson}, \"attacks\": [{atksJson}]" ++ "}"

private def printLPNSummary (s : LPN.LPNEstimateSummary) : IO Unit := do
  let mStr := if s.params.m == 0 then "+∞" else toString s.params.m
  IO.println s!"LPN Instance : {if s.params.tag.isEmpty then "custom" else s.params.tag} (n={s.params.n}, m={mStr}, mod={s.params.modulus.name}, noise={s.params.noise.name}, form={s.params.form.name})"
  IO.println s!"Mode         : {s.mode} ({if s.quantumMode then "quantum" else "classical"}, certified rational intervals)"
  for a in s.attacks do
    IO.println s!"  {EstimateReport.formatSummary (summarizeLPNAttack a)}"
  match s.bestRopLog2 with
  | none => IO.println "Minimum cost : ∞ (no finite attack found)"
  | some best =>
    IO.println s!"Minimum cost : ≈2^{Interval.formatRat best.mid 1} [2^{Interval.formatRat best.lo 2}, 2^{Interval.formatRat best.hi 2}] ({s.bestAttack})"

def runCLI (args : List String) : IO UInt32 := do
  match args with
  | [] | ["--help"] | ["-h"] | ["help"] =>
    IO.println usage
    return 0
  | ["list-schemes"] =>
    IO.println "Available LWE / RLWE / MLWE parameter presets:"
    for (name, p) in Schemes.allSchemes do
      let mStr := match p.m with | none => "oo" | some m => toString m
      IO.println s!"  {name} (n={p.n}, q={p.q}, m={mStr}{ringMeta p})"
    return 0
  | ["list-lwr-schemes"] =>
    IO.println "Available LWR / MLWR parameter presets (crypto-notes/000062-lwr-from-lwe + Saber):"
    for (name, lp) in LWR.Presets.allLWRPresets do
      let mStr := match lp.m with | none => "oo" | some m => toString m
      let structStr :=
        if lp.ringDegree > 1 then s!", MLWR {lp.moduleRank}×{lp.ringDegree}" else ""
      IO.println s!"  {name} (n={lp.n}, q={lp.q}, p={lp.p}, o={lp.offset}, m={mStr}{structStr})"
    return 0
  | ["list-ntru-schemes"] =>
    IO.println "Available NTRU / Falcon SKR parameter presets (lattice-estimator/estimator/schemes.py):"
    for (name, np) in NTRU.allPresets do
      IO.println s!"  {name} (n={np.n}, q={np.q}, m={np.effectiveM}, type={np.ntruType.name})"
    return 0
  | ["list-sis-schemes"] =>
    IO.println "Available SIS / MSIS parameter presets (Dilithium & Falcon Unforgeability):"
    for (name, sp) in SIS.allPresets do
      let normStr := match sp.norm with | .l2 => "ℓ₂" | .linf => "ℓ_∞"
      IO.println s!"  {name} (n={sp.n}, q={sp.q}, m={sp.effectiveM}, bound={Interval.formatRat sp.lengthBound 2}, norm={normStr})"
    return 0
  | ["list-lpn-schemes"] =>
    IO.println "Available LPN & Syndrome Decoding parameter presets (Classic LPN, Ferret/PCG, LWYY24, NIST Code-Based PQC):"
    for (name, lp) in LPN.allPresets do
      let mStr := if lp.m == 0 then "oo" else toString lp.m
      IO.println s!"  {name} (n={lp.n}, m={mStr}, mod={lp.modulus.name}, noise={lp.noise.name}, form={lp.form.name})"
    return 0
  | "lpn" :: subcmd :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let p := opts.lpnParams
      match subcmd.toLower with
      | "rough" =>
        let rep := LPN.estimateRough p
        if opts.jsonOutput then IO.println (lpnSummaryToJson rep) else printLPNSummary rep
        return 0
      | "full" =>
        let rep := LPN.estimateFull p
        if opts.jsonOutput then IO.println (lpnSummaryToJson rep) else printLPNSummary rep
        return 0
      | "tight" =>
        let rep := LPN.estimateTight p
        if opts.jsonOutput then IO.println (lpnSummaryToJson rep) else printLPNSummary rep
        return 0
      | "quantum" =>
        let rep := LPN.estimateQuantum p
        if opts.jsonOutput then IO.println (lpnSummaryToJson rep) else printLPNSummary rep
        return 0
      | other =>
        let resOpt : Option LPN.LPNAttackResult :=
          match other with
          | "gauss" => some (LPN.estimateGauss p)
          | "pooled_gauss" | "pooled-gauss" => some (LPN.estimatePooledGauss p)
          | "bkw" | "lpn_bkw" => some (LPN.estimateLPNBKW p)
          | "prange" => some (LPN.estimatePrange p)
          | "stern" | "stern_dumer" | "dumer" => some (LPN.estimateSternDumer p)
          | "bjmm" => some (LPN.estimateBJMM p)
          | "both_may" | "both-may" => some (LPN.estimateBothMay p)
          | "reg_isd" | "reg-isd" => some (LPN.estimateRegularISD p)
          | "alg_rsd" | "alg-rsd" => some (LPN.estimateAlgebraicRSD p)
          | "sd2" => some (LPN.estimateSD2 p)
          | "dual3" => some (LPN.estimateDual3 p)
          | "ring_halving" | "ring-halving" => some (LPN.estimateRingHalving p opts.quantum)
          | "lattice" | "lwe_lattice" => some (LPN.estimateLPNViaLattice p opts.model)
          | "qprange" => some (LPN.estimateQuantumPrange p)
          | "qwalk_isd" => some (LPN.estimateQuantumWalkISD p)
          | "qsieve_isd" => some (LPN.estimateQuantumSieveISD p)
          | "qbkw" | "qbkw_lpn" => some (LPN.estimateQuantumBKW p)
          | "qsd2" => some (LPN.estimateQuantumSD2 p)
          | _ => none
        match resOpt with
        | none =>
          IO.eprintln s!"Unknown lpn subcommand '{other}'. Use rough, full, tight, quantum, gauss, pooled_gauss, bkw, prange, stern, bjmm, both_may, reg_isd, alg_rsd, sd2, dual3, ring_halving, or lattice."
          return 1
        | some r =>
          let s := summarizeLPNAttack r
          if opts.jsonOutput then IO.println (attackToJson s)
          else IO.println (EstimateReport.formatSummary s)
          return 0
  | "certify-lpn" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-lpn requires --bits <target>"; return 1
      | some bits =>
        let p := opts.lpnParams
        let prec := opts.certPrecOpt.getD 16
        let sd2Prec := max prec (if p.m ≥ 100000 then 40 else prec)
        let incInfo := !opts.lpnNoInfo
        let incPrange := !opts.lpnNoPrange
        let incISD := !opts.lpnNoISD
        let incRepSafe := opts.lpnWithRepSafe
        let ellMax := opts.lpnEllMax
        let incBKW := !opts.lpnNoBKW
        let incCovBKW := opts.lpnWithCoveringBKW
        let incSD2 := !opts.lpnNoSD2
        let okInfo := !incInfo || LPN.certifyInfoTheoreticLowerBound p bits opts.quantum prec
        let okPrange := !incPrange || LPN.certifyPrangeUnbounded p bits opts.quantum prec
        let okISD := !incISD || LPN.certifyISDUnbounded p bits opts.quantum prec
        let okRepSafe := !incRepSafe || LPN.certifyISDRepSafeUnbounded p bits ellMax opts.quantum prec
        let okBKW := !incBKW || LPN.certifyLPNBKWUnbounded p bits opts.quantum prec
        let okCovBKW := !incCovBKW || LPN.certifyLPNCoveringBKWUnbounded p bits opts.quantum prec
        let okSD2 := !incSD2 || LPN.certifySD2Unbounded p bits opts.quantum sd2Prec
        let rwBinomOpt := LPN.randomWeightBinomParams p
        let rwT0Opt : Option Nat :=
          match opts.lpnTailBitsOpt, rwBinomOpt with
          | some tailBits, some _ =>
            match opts.lpnWeightFloorOpt with
            | some t0 => some t0
            | none => LPN.findCertifiedWeightFloorForParams p tailBits prec
          | _, _ => none
        let okTail : Bool :=
          match opts.lpnTailBitsOpt with
          | none => true
          | some tailBits =>
            match rwT0Opt with
            | some t0 => LPN.certifyRandomWeightLPN p t0 bits tailBits opts.quantum incISD incRepSafe ellMax prec
            | none => false
        let allOk := okInfo && okPrange && okISD && okRepSafe && okBKW && okCovBKW && okSD2 && okTail
        let mStr := if p.m == 0 then "∞" else toString p.m
        if opts.jsonOutput then
          let t0Json := match rwT0Opt with | some t0 => toString t0 | none => "null"
          IO.println ("{" ++ s!"\"tag\": \"{jsonEscape p.tag}\", \"n\": {p.n}, \"m\": {if p.m == 0 then "null" else toString p.m}, \"target_bits\": {Interval.formatRat bits 2}, \"quantum\": {opts.quantum}, \"info\": {okInfo}, \"prange\": {okPrange}, \"isd\": {okISD}, \"rep_safe_isd\": {okRepSafe}, \"bkw\": {okBKW}, \"covering_bkw\": {okCovBKW}, \"sd2\": {okSD2}, \"random_weight\": {okTail}, \"weight_floor\": {t0Json}, \"certified\": {allOk}" ++ "}")
        else
          let qTag := if opts.quantum then "QUANTUM UNBOUNDED" else "UNBOUNDED"
          IO.println s!"{qTag} LPN Certified Check (≥ 2^{Interval.formatRat bits 2}, prec={prec}):"
          IO.println s!"  Instance     : {if p.tag.isEmpty then "custom" else p.tag} (n={p.n}, m={mStr}, mod={p.modulus.name}, noise={p.noise.name}, form={p.form.name})"
          if incInfo then IO.println s!"  Info-Theor.  : {if okInfo then "PASS (Shannon/combinatorial entropy floor)" else "FAIL"}"
          if incPrange then IO.println s!"  Prange       : {if okPrange then "PASS (unbounded ∀ N', ring-halving-safe)" else "FAIL"}"
          if incISD then IO.println s!"  Gen. ISD     : {if okISD then "PASS (unbounded ∀ p, ∀ ℓ)" else "FAIL"}"
          if incRepSafe then IO.println s!"  Rep-Safe ISD : {if okRepSafe then s!"PASS (unbounded ∀ p, ∀ ℓ ≤ {ellMax})" else "FAIL"}"
          if incBKW then IO.println s!"  LPN-BKW      : {if okBKW then "PASS (unbounded ∀ a ≥ 0, ∀ b ≥ 1)" else "FAIL"}"
          if incCovBKW then IO.println s!"  Covering BKW : {if okCovBKW then "PASS (unbounded ∀ a, b, ∀ ρ ≥ 0)" else "FAIL"}"
          if incSD2 then IO.println s!"  SD 2.0       : {if okSD2 then s!"PASS (unbounded ∀ u ≤ kEff, ∀ w ≥ 1, prec={sd2Prec})" else "FAIL"}"
          match opts.lpnTailBitsOpt with
          | none => pure ()
          | some tailBits =>
            match rwBinomOpt, rwT0Opt with
            | some (bigN, tauBin), some t0 =>
              IO.println s!"  Random-Weight: {if okTail then s!"PASS (Bin({bigN}, {Interval.formatRat tauBin 4}), t0={t0}, Pr[W ≤ {t0}] ≤ 2^-{Interval.formatRat tailBits 2} + Prange/ISD)" else s!"FAIL (Bin({bigN}, {Interval.formatRat tauBin 4}), t0={t0})"}"
            | some (bigN, tauBin), none =>
              IO.println s!"  Random-Weight: FAIL (Bin({bigN}, {Interval.formatRat tauBin 4}): no weight floor clears tail ≤ 2^-{Interval.formatRat tailBits 2})"
            | none, _ =>
              IO.println "  Random-Weight: FAIL (instance has no finite random-weight binomial model)"
          IO.println s!"  Status       : {if allOk then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if allOk then
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitLPNUnboundedCertificate p bits opts.quantum incInfo incPrange incISD incBKW incSD2 prec incCovBKW incRepSafe ellMax opts.lpnTailBitsOpt rwT0Opt
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
  | "certify-hybrid-lwe-lpn" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.lweBitsOpt, opts.lpnBitsOpt, opts.kBitsOpt, opts.targetBits with
      | some lweBits, some lpnBits, some kBits, some bits =>
        let prec := opts.certPrecOpt.getD 16
        let okHedged := LPNReductions.certifyHybridLWELPNHedged lweBits lpnBits bits kBits prec
        let okMax := LPNReductions.certifyHybridLWELPNSecurity lweBits lpnBits bits kBits prec
        let okHybrid := if opts.hybridHedged then okHedged else okMax
        let lweBound := LPNReductions.translateHybridFromLWEBits lweBits
        let lpnBound := LPNReductions.translateHybridFromLPNBits lpnBits kBits prec
        let consistencyOpt : Option Bool := match opts.hybridLWEScheme, opts.hybridWBitsOpt with
          | some lp, some wBits => some (LPNReductions.checkHybridLWELPNConsistency lp wBits kBits)
          | _, _ => none
        let okSrcLWE : Bool := match opts.hybridLWEScheme with
          | none => true
          | some lp =>
            PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded lp opts.model lweBits true 16 prec ||
            PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded lp opts.model lweBits false 16 prec
        let okSrcLPN : Bool := match opts.hybridLPNScheme with
          | none => true
          | some lpnP =>
            LPN.certifyInfoTheoreticLowerBound lpnP lpnBits opts.quantum prec &&
            LPN.certifyPrangeUnbounded lpnP lpnBits opts.quantum prec &&
            LPN.certifyLPNBKWUnbounded lpnP lpnBits opts.quantum prec
        let allOk := okHybrid && okSrcLWE && okSrcLPN
        if opts.jsonOutput then
          IO.println ("{" ++ s!"\"lwe_bits\": {Interval.formatRat lweBits 2}, \"lpn_bits\": {Interval.formatRat lpnBits 2}, \"k_bits\": {kBits}, \"target_bits\": {Interval.formatRat bits 2}, \"hedged\": {opts.hybridHedged}, \"hedged_ok\": {okHedged}, \"from_lwe_bits\": {Interval.formatRat lweBound 2}, \"from_lpn_bits\": {Interval.formatRat lpnBound 2}, \"hybrid_ok\": {okHybrid}, \"src_lwe_ok\": {okSrcLWE}, \"src_lpn_ok\": {okSrcLPN}, \"certified\": {allOk}" ++ "}")
        else
          let modeTag := if opts.hybridHedged then "Hedged Disjunctive (hLWE ∨ hLPN)" else "Dual-Assumption"
          IO.println s!"{modeTag} Hybrid LWE+LPN Certified Check (000063 Thm 6.1 & LWYY24 Thm 5, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Parameters   : lweBits={Interval.formatRat lweBits 2}, lpnBits={Interval.formatRat lpnBits 2}, kBits={kBits}"
          IO.println s!"  Bounds       : from_LWE=2^{Interval.formatRat lweBound 2} (0b loss), from_LPN=2^{Interval.formatRat lpnBound 2} (-log₂({kBits})b loss)"
          if opts.hybridHedged then
            IO.println s!"  Hybrid Check : {if okHybrid then "PASS (hedged: target ≤ min(lweBits, lpnBits - log₂ kBits), true hLWE ∨ hLPN)" else "FAIL (hedged requires BOTH branches ≥ target)"}"
          else
            IO.println s!"  Hybrid Check : {if okHybrid then (if okHedged then "PASS (target ≤ min(lweBits, lpnBits - log₂ kBits); upgrades cert to true hLWE ∨ hLPN)" else "PASS (target ≤ max(lweBits, lpnBits - log₂ kBits))") else "FAIL"}"
          match consistencyOpt, opts.hybridWBitsOpt with
          | some true, some wBits =>
            IO.println s!"  Consistency  : PASS (q = 2^({wBits} + {kBits}) and xe = uniform of width 2^{wBits})"
          | some false, some wBits =>
            IO.println s!"  Consistency  : WARNING (--lwe-scheme modulus/noise does not match ZMod (2^{wBits} · 2^{kBits}) uniform noise!)"
          | _, _ => pure ()
          match opts.hybridLWEScheme with
          | some lp => IO.println s!"  Source LWE   : {if okSrcLWE then s!"PASS ({lp.tag}, {opts.model.name} unbounded uSVP ≥ {Interval.formatRat lweBits 2}b)" else s!"FAIL ({lp.tag})"}"
          | none => pure ()
          match opts.hybridLPNScheme with
          | some lpnP => IO.println s!"  Source LPN   : {if okSrcLPN then s!"PASS ({lpnP.tag}, unbounded info+prange+bkw ≥ {Interval.formatRat lpnBits 2}b)" else s!"FAIL ({lpnP.tag})"}"
          | none => pure ()
          IO.println s!"  Status       : {if allOk then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if allOk then
          match opts.emitCertPath with
          | some path =>
            let lweP := opts.hybridLWEScheme.getD opts.params
            let lpnP := opts.hybridLPNScheme.getD opts.lpnParams
            let src := Certificate.emitHybridLWELPNCertificate lweP lpnP opts.model lweBits lpnBits bits kBits opts.quantum prec opts.hybridLWEScheme.isSome opts.hybridLPNScheme.isSome true
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
      | _, _, _, _ =>
        IO.eprintln "Error: certify-hybrid-lwe-lpn requires --lwe-bits <B1> --lpn-bits <B2> --k-bits <k> --bits <B>"
        return 1
  | "certify-cheap-sampler" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.srcBitsOpt, opts.targetBits, opts.lwrJ, opts.nuOpt with
      | some srcBits, some bits, some jVal, some nu =>
        let nSrc := opts.params.n
        let mVal := opts.params.m.getD 0
        let prec := opts.certPrecOpt.getD 16
        if mVal == 0 then
          IO.eprintln "Error: certify-cheap-sampler requires finite --m <m>"
          return 1
        let resolved : Except String (Rat × Rat × Rat × Option (Rat × Nat × Rat)) :=
          match opts.sigmaOpt, opts.tailBoundOpt with
          | some sigma, some bCut =>
            let delta := LPNReductions.discreteGaussianTailUpper sigma bCut prec
            let (lV, bV, tV) := LPNReductions.truncatedGaussianTailCutParams delta mVal jVal
            .ok (lV, bV, tV, some (sigma, bCut, delta))
          | _, _ =>
            match opts.cheapLOpt, opts.cheapBetaOpt, opts.cheapThetaOpt with
            | some lV, some bV, some tV => .ok (lV, bV, tV, none)
            | _, _, _ => .error "certify-cheap-sampler requires either (--sigma <r> --tail-bound <B>) or (--L <r> --beta <r> --theta <r>)"
        match resolved with
        | .error msg => IO.eprintln s!"Error: {msg}"; return 1
        | .ok (lVal, betaVal, thetaVal, gaussInfo) =>
          let ok := match gaussInfo with
            | some (sigma, bCut, _) =>
              LPNReductions.certifyTruncatedGaussianTailCut srcBits bits nSrc mVal jVal nu sigma bCut prec
            | none =>
              LPNReductions.certifyCheapSamplerSecurity srcBits bits nSrc mVal jVal nu lVal betaVal thetaVal prec
          let achieved := LPNReductions.translateCheapSamplerBits srcBits nSrc mVal jVal nu lVal betaVal thetaVal prec
          if opts.jsonOutput then
            IO.println ("{" ++ s!"\"n_src\": {nSrc}, \"n_tgt\": {nSrc + jVal}, \"m\": {mVal}, \"J\": {jVal}, \"nu\": {Interval.formatRat nu 6}, \"L\": {Interval.formatRat lVal 8}, \"beta\": {Interval.formatRat betaVal 8}, \"theta\": {Interval.formatRat thetaVal 4}, \"src_bits\": {Interval.formatRat srcBits 2}, \"target_bits\": {Interval.formatRat bits 2}, \"achieved_bits\": {Interval.formatRat achieved 4}, \"certified\": {ok}" ++ "}")
          else
            IO.println s!"CLOSED CheapSampler Probabilistic Error Cancellation Check (000063 Thm 6.5 + Lemma 6.2, ≥ 2^{Interval.formatRat bits 2}):"
            IO.println s!"  Parameters   : nSrc={nSrc} (nTgt={nSrc + jVal}), m={mVal}, J={jVal}, ν={Interval.formatRat nu 6}, srcBits={Interval.formatRat srcBits 2}"
            match gaussInfo with
            | some (sigma, bCut, delta) =>
              IO.println s!"  Gaussian Cut : σ={Interval.formatRat sigma 4}, ±B=±{bCut}, certified tail δ ≤ {Interval.formatRat delta 10}"
            | none => pure ()
            IO.println s!"  Signed Shift : L={Interval.formatRat lVal 8}, β={Interval.formatRat betaVal 8}, θ={Interval.formatRat thetaVal 4}"
            IO.println s!"  Achieved LB  : ≥ 2^{Interval.formatRat achieved 4}"
            IO.println s!"  Status       : {if ok then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
          if ok then
            match opts.emitCertPath with
            | some path =>
              let src := match gaussInfo with
                | some (sigma, bCut, _) =>
                  Certificate.emitTruncatedGaussianTailCutCertificate srcBits bits nSrc mVal jVal nu sigma bCut prec
                | none =>
                  Certificate.emitCheapSamplerCertificate srcBits bits nSrc mVal jVal nu lVal betaVal thetaVal prec
              IO.FS.writeFile path src
              if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            return 2
      | _, _, _, _ =>
        IO.eprintln "Error: certify-cheap-sampler requires --src-bits <B0> --bits <B> --n <n> --m <m> --j <J> --nu <r>"
        return 1
  | "certify-other-law" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.srcBitsOpt, opts.log2KLOpt, opts.targetBits, opts.rhoOpt with
      | some srcBits, some log2KL, some bits, some rho =>
        let nSrc := opts.params.n
        let prec := opts.certPrecOpt.getD 16
        let ok := LPNReductions.certifyOtherLawSecurity srcBits log2KL bits nSrc rho prec
        let achieved := LPNReductions.translateOtherLawBits srcBits log2KL nSrc rho prec
        if opts.jsonOutput then
          IO.println ("{" ++ s!"\"n_src\": {nSrc}, \"n_tgt\": {nSrc + 2}, \"rho\": {rho}, \"src_bits\": {Interval.formatRat srcBits 2}, \"log2_kl\": {Interval.formatRat log2KL 4}, \"target_bits\": {Interval.formatRat bits 2}, \"achieved_bits\": {Interval.formatRat achieved 4}, \"certified\": {ok}" ++ "}")
        else
          IO.println s!"CLOSED OtherLaw Rényi-2 Decision Transfer Check (000063 Thm 6.4 + Lemma 6.2(a), ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Parameters   : nSrc={nSrc} (nTgt={nSrc + 2}), rho={rho}, srcBits={Interval.formatRat srcBits 2}, log2(K·L) ≤ {Interval.formatRat log2KL 4}"
          IO.println s!"  Achieved LB  : ≥ 2^{Interval.formatRat achieved 4}"
          IO.println s!"  Status       : {if ok then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if ok then
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitOtherLawCertificate srcBits log2KL bits nSrc rho prec
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
      | _, _, _, _ =>
        IO.eprintln "Error: certify-other-law requires --src-bits <B0> --log2-kl <L> --bits <B> --n <nSrc> --rho <rho>"
        return 1
  | "certify-leaky-error" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.srcBitsOpt, opts.targetBits, opts.kLeaksOpt with
      | some srcBits, some bits, some kLeaks =>
        let nVal := opts.params.n
        let qVal := opts.params.q
        let prec := opts.certPrecOpt.getD 16
        let ok := LPNReductions.certifyLeakySecurityFull srcBits bits nVal qVal kLeaks prec
        let achieved := LPNReductions.translateErrorLeakFullBits srcBits nVal qVal kLeaks prec
        if opts.jsonOutput then
          IO.println ("{" ++ s!"\"n\": {nVal}, \"q\": {qVal}, \"k_leaks\": {kLeaks}, \"src_bits\": {Interval.formatRat srcBits 2}, \"target_bits\": {Interval.formatRat bits 2}, \"achieved_bits\": {Interval.formatRat achieved 4}, \"certified\": {ok}" ++ "}")
        else
          IO.println s!"CLOSED Leaky Error Equations Check (000063 Thm 5.2 NoiseHints over F_{qVal}, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Parameters   : n={nVal}, q={qVal}, kLeaks={kLeaks}, srcBits={Interval.formatRat srcBits 2}"
          IO.println s!"  Achieved LB  : ≥ 2^{Interval.formatRat achieved 4}"
          IO.println s!"  Status       : {if ok then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if ok then
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitLeakyErrorCertificate srcBits bits nVal qVal kLeaks prec
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
      | _, _, _ =>
        IO.eprintln "Error: certify-leaky-error requires --src-bits <B0> --bits <B> --n <n> --q <q> --k-leaks <k>"
        return 1
  | "certify-primal-dual" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.srcBitsOpt, opts.targetBits, opts.rDualOpt, opts.pPrimeOpt with
      | some srcBits, some bits, some rVal, some pVal =>
        let nVal := opts.params.n
        let eVal := opts.eExpOpt.getD 1
        let prec := opts.certPrecOpt.getD 16
        let isPrimeP : Bool :=
          if pVal < 2 then false
          else if pVal == 2 then true
          else if pVal % 2 == 0 then false
          else
            let rec checkOdd (d : Nat) (fuel : Nat) : Bool :=
              match fuel with
              | 0 => true
              | f + 1 =>
                if d * d > pVal then true
                else if pVal % d == 0 then false
                else checkOdd (d + 2) f
            checkOdd 3 (Nat.sqrt pVal + 1)
        let ok := isPrimeP && eVal ≥ 1 &&
          LPNReductions.certifyPrimalToDualSecurity srcBits bits nVal rVal pVal prec
        let achieved :=
          if isPrimeP && eVal ≥ 1 then
            LPNReductions.translatePrimalToDualBits srcBits nVal rVal pVal prec
          else 0
        if opts.jsonOutput then
          IO.println ("{" ++ s!"\"n\": {nVal}, \"r\": {rVal}, \"m\": {nVal + rVal}, \"p\": {pVal}, \"e\": {eVal}, \"p_prime\": {isPrimeP}, \"src_bits\": {Interval.formatRat srcBits 2}, \"target_bits\": {Interval.formatRat bits 2}, \"achieved_bits\": {Interval.formatRat achieved 4}, \"certified\": {ok}" ++ "}")
        else
          IO.println s!"CLOSED Primal ↔ Dual Local-Ring Check (000063 Thm 4.4 over ZMod ({pVal}^{eVal}), ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Parameters   : n={nVal}, r={rVal} (m={nVal + rVal}), p={pVal} (prime={isPrimeP}), e={eVal}, srcBits={Interval.formatRat srcBits 2}"
          IO.println s!"  Achieved LB  : ≥ 2^{Interval.formatRat achieved 4}"
          IO.println s!"  Status       : {if ok then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if ok then
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitPrimalDualCertificate srcBits bits nVal rVal pVal eVal prec
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
      | _, _, _, _ =>
        IO.eprintln "Error: certify-primal-dual requires --src-bits <B0> --bits <B> --n <n> --r <r> --p <p> [--e <e>]"
        return 1
  | "certify-exact-to-regular" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.srcBitsOpt, opts.targetBits, opts.tWeightOpt, opts.blockLenOpt, opts.alphaOpt with
      | some srcBits, some bits, some tVal, some blockLen, some alphaVal =>
        let nVal := opts.params.n
        let zmod2 := !opts.exactToRegField
        let ok := blockLen ≥ 1 &&
          LPNReductions.certifyExactToRegularLPNSecurity srcBits bits tVal alphaVal
        let achieved :=
          if blockLen ≥ 1 then
            LPNReductions.translateExactToRegularLPNBits srcBits tVal alphaVal
          else 0
        let nTgt := nVal + alphaVal * tVal
        let mSrc := (alphaVal * tVal) * blockLen
        let mTgt := (alphaVal * tVal) * (blockLen + 1)
        let ringTag := if zmod2 then "ZMod 2" else "general finite field F"
        if opts.jsonOutput then
          IO.println ("{" ++ s!"\"n\": {nVal}, \"n_tgt\": {nTgt}, \"m_src\": {mSrc}, \"m_tgt\": {mTgt}, \"t\": {tVal}, \"t_tgt\": {alphaVal * tVal}, \"block_len\": {blockLen}, \"alpha\": {alphaVal}, \"zmod2\": {zmod2}, \"src_bits\": {Interval.formatRat srcBits 2}, \"target_bits\": {Interval.formatRat bits 2}, \"achieved_bits\": {Interval.formatRat achieved 4}, \"certified\": {ok}" ++ "}")
        else
          IO.println s!"CLOSED Exact-to-Regular LPN Check (LWYY24 Thm 2 over {ringTag}, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Parameters   : n={nVal} → n'={nTgt}, m={mSrc} → m'={mTgt}, t={tVal} → t'={alphaVal * tVal}, B={blockLen}, α={alphaVal}"
          IO.println s!"  Achieved LB  : ≥ 2^{Interval.formatRat achieved 4} (srcBits={Interval.formatRat srcBits 2}, loss t/α={if alphaVal == 0 then "∞" else Interval.formatRat ((tVal : Rat) / (alphaVal : Rat)) 2}b)"
          IO.println s!"  Status       : {if ok then "CERTIFIED UNBOUNDED (PASS)" else "REJECTED"}"
        if ok then
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitExactToRegularLPNCertificate srcBits bits nVal tVal blockLen alphaVal zmod2
            IO.FS.writeFile path src
            if !opts.jsonOutput then IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          return 2
      | _, _, _, _, _ =>
        IO.eprintln "Error: certify-exact-to-regular requires --src-bits <B0> --bits <B> --n <n> --t <t> --block-len <B_len> --alpha <alpha>"
        return 1
  | "ntru" :: subcmd :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match subcmd.toLower with
      | "rough" =>
        let rep := NTRU.estimateRough opts.ntruParams
        if opts.jsonOutput then IO.println (ntruReportToJson rep)
        else printNTRUReport rep
        return 0
      | "full" =>
        let rep := NTRU.estimateFull opts.ntruParams opts.model opts.simulator
        if opts.jsonOutput then IO.println (ntruReportToJson rep)
        else printNTRUReport rep
        return 0
      | "tight" =>
        let rep := NTRU.estimateTight opts.ntruParams opts.model opts.simulator
        if opts.jsonOutput then IO.println (ntruReportToJson rep)
        else printNTRUReport rep
        return 0
      | "quantum" =>
        let qModel := if opts.explicitModel then opts.model else RedCostModel.BCSS23_d4f
        let qSim := if opts.explicitSim then opts.simulator else SimulatorKind.pnjBkz 0
        let rep := NTRU.estimateQuantum opts.ntruParams opts.tightSearch qModel qSim opts.qram
        if opts.jsonOutput then IO.println (ntruReportToJson rep)
        else printNTRUReport rep
        return 0
      | "usvp" =>
        let s := NTRU.summarizeUSVP (NTRU.estimateUSVP opts.ntruParams opts.model opts.simulator)
        if opts.jsonOutput then IO.println (ntruAttackToJson s)
        else IO.println (NTRU.NTRUEstimateReport.formatSummary s)
        return 0
      | "dsd" =>
        let s := NTRU.summarizeDSD (NTRU.estimateDSD opts.ntruParams opts.model opts.simulator)
        if opts.jsonOutput then IO.println (ntruAttackToJson s)
        else IO.println (NTRU.NTRUEstimateReport.formatSummary s)
        return 0
      | "bdd" =>
        let s := NTRU.summarizeHybrid (NTRU.estimateBDD opts.ntruParams opts.model opts.simulator)
        if opts.jsonOutput then IO.println (ntruAttackToJson s)
        else IO.println (NTRU.NTRUEstimateReport.formatSummary s)
        return 0
      | "hybrid" | "bdd_hybrid" =>
        let s := NTRU.summarizeHybrid (NTRU.estimateHybrid opts.ntruParams false false opts.model opts.simulator)
        if opts.jsonOutput then IO.println (ntruAttackToJson s)
        else IO.println (NTRU.NTRUEstimateReport.formatSummary s)
        return 0
      | "mitm" | "bdd_mitm_hybrid" =>
        let s := NTRU.summarizeHybrid (NTRU.estimateHybrid opts.ntruParams true true opts.model opts.simulator)
        if opts.jsonOutput then IO.println (ntruAttackToJson s)
        else IO.println (NTRU.NTRUEstimateReport.formatSummary s)
        return 0
      | other =>
        IO.eprintln s!"Unknown ntru subcommand '{other}'. Use rough, full, tight, quantum, usvp, dsd, bdd, hybrid, or mitm."
        return 1
  | "sis" :: subcmd :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let shape := simToSISShape opts.simulator
      match subcmd.toLower with
      | "rough" =>
        let rep := SIS.estimateRough opts.sisParams
        let rShape := match opts.sisParams.norm with | .linf => SIS.SISShapeModel.lgsa | .l2 => SIS.SISShapeModel.zgsa
        if opts.jsonOutput then IO.println (sisSummaryToJson rep "rough" (.ADPS16 .classical) rShape)
        else printSISSummary rep "rough" (.ADPS16 .classical) rShape
        return 0
      | "full" =>
        let rep := SIS.estimateFull opts.sisParams opts.model shape
        if opts.jsonOutput then IO.println (sisSummaryToJson rep "full" opts.model shape)
        else printSISSummary rep "full" opts.model shape
        return 0
      | "tight" =>
        let rep := SIS.estimateTight opts.sisParams opts.model shape
        if opts.jsonOutput then IO.println (sisSummaryToJson rep "tight" opts.model shape)
        else printSISSummary rep "tight" opts.model shape
        return 0
      | "quantum" =>
        let qModel := if opts.explicitModel then opts.model else RedCostModel.BCSS23_d4f
        let qShape := if opts.explicitSim then shape else SIS.SISShapeModel.lgsa
        let rep := SIS.estimateQuantum opts.sisParams opts.tightSearch qModel qShape
        let modeStr := if opts.tightSearch then "quantum-tight" else "quantum"
        if opts.jsonOutput then IO.println (sisSummaryToJson rep modeStr qModel qShape)
        else printSISSummary rep modeStr qModel qShape
        return 0
      | "lattice" =>
        let s := match opts.sisParams.norm with
          | .l2 => summarizeSISEuclidean (SIS.estimateEuclidean opts.sisParams opts.model)
          | .linf => summarizeSISInfinity (SIS.estimateInfinity opts.sisParams opts.model shape)
        if opts.jsonOutput then IO.println (attackToJson s)
        else IO.println (EstimateReport.formatSummary s)
        return 0
      | "large_norm" | "large-norm" =>
        let lnShape := if opts.explicitSim then shape else .zgsa
        let s := summarizeSISLargeNorm (SIS.estimateLargeNorm opts.sisParams opts.model lnShape opts.exactLift)
        if opts.jsonOutput then IO.println (attackToJson s)
        else IO.println (EstimateReport.formatSummary s)
        return 0
      | other =>
        IO.eprintln s!"Unknown sis subcommand '{other}'. Use rough, full, tight, quantum, lattice, or large_norm."
        return 1
  | "certify-ntru" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-ntru requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let p := opts.ntruParams
        let mEff : RedCostModel :=
          if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
        let qEff : Bool := opts.quantum || mEff.isQuantum
        let okPre := NTRU.precomputeGuard p certPrec
        let pNorm := p.normalize certPrec
        let rawH : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
        let hSplitBits : Rat := rawH
        let guessScale : Rat := if qEff || opts.ntruMitmHybrid then 1 / 2 else 1
        let ampScale : Rat := if qEff then 1 / 2 else 1
        let useRingRot : Bool := p.ntruType != .matrix
        let okHyb : Bool :=
          if !opts.withHybrid then true
          else okPre && rawH > 0 &&
            (NTRU.certifyHybridUnbounded p mEff bits hSplitBits guessScale useRingRot 16 16 16 certPrec ampScale ||
             NTRU.certifyHybridUnbounded p mEff bits hSplitBits guessScale useRingRot 8 16 16 certPrec ampScale)
        let okBabai : Bool :=
          if !opts.ntruWithBabai then true
          else okPre && rawH > 0 &&
            (NTRU.certifyBabaiHybridUnbounded p mEff bits hSplitBits guessScale useRingRot 16 16 certPrec ampScale ||
             NTRU.certifyBabaiHybridUnbounded p mEff bits hSplitBits guessScale useRingRot 8 16 certPrec ampScale)
        let okMitm : Bool :=
          if !opts.withMITM then true
          else NTRU.certifyMITMAndSupportUnbounded p bits qEff certPrec
        if opts.provableCert then
          let okProv := okPre && NTRU.certifyUSVPProvableProfileUnbounded p mEff bits 16 certPrec
          IO.println s!"UNBOUNDED Provable NTRU Certified Check (Blichfeldt–Stirling / Mordell GH-Free & GSA-Free, {mEff.name}, ∀ β ≥ 2, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Instance     : {if p.tag.isEmpty then "custom" else p.tag} (n={p.n}, q={p.q}, type={p.ntruType.name})"
          IO.println s!"  Precompute   : {if okPre then "PASS" else "FAIL"}"
          IO.println s!"  Provable uSVP: {if okProv then "PASS (GH-free & GSA-free ∀ β ≥ 2, ∀ d ∈ [max n β, 2n])" else "FAIL"}"
          if opts.withHybrid then
            IO.println s!"  NTRU Hybrid  : {if okHyb then s!"PASS (unbounded ∀ ζ ≤ n, H_∞ ≥ {Interval.formatRat hSplitBits 3}b, guessScale={Interval.formatRat guessScale 2}, rot={useRingRot}, quantum={qEff})" else "FAIL"}"
          if opts.ntruWithBabai then
            IO.println s!"  NTRU Babai   : {if okBabai then s!"PASS (unbounded η=1 Babai ∀ ζ ≤ n, H_∞ ≥ {Interval.formatRat hSplitBits 3}b, guessScale={Interval.formatRat guessScale 2}, rot={useRingRot}, quantum={qEff})" else "FAIL"}"
          if opts.withMITM then
            IO.println s!"  NTRU MITM/Sup: {if okMitm then s!"PASS (exact support + May21 Rep-0, quantum={qEff})" else "FAIL"}"
          if okProv && okHyb && okBabai && okMitm then
            IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitNTRUUnboundedCertificate p mEff bits true false false 16 certPrec opts.withHybrid opts.withMITM qEff opts.ntruMitmHybrid opts.ntruWithBabai
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
        else
          let okUsvp := okPre && NTRU.certifyUSVPUnbounded p mEff bits 16 certPrec
          let okBdd := okPre && NTRU.certifyBDDUnbounded p mEff bits 16 16 certPrec
          let okDsd := okPre && NTRU.certifyDSDUnbounded p mEff bits 16 certPrec
          let qTag := if qEff then "QUANTUM UNBOUNDED" else "UNBOUNDED"
          IO.println s!"{qTag} NTRU Certified Check ({mEff.name}, homogeneous GSA, ∀ β ≥ 2, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Instance     : {if p.tag.isEmpty then "custom" else p.tag} (n={p.n}, q={p.q}, type={p.ntruType.name})"
          IO.println s!"  Precompute   : {if okPre then "PASS" else "FAIL"}"
          IO.println s!"  NTRU uSVP    : {if okUsvp then "PASS (unbounded ∀ β ≥ 2, ∀ d ∈ [max n β, 2n])" else "FAIL"}"
          IO.println s!"  NTRU BDD     : {if okBdd then "PASS (unbounded ∀ β ≥ 2, ∀ η ≥ 2, ∀ d)" else "FAIL"}"
          IO.println s!"  NTRU DSD     : {if okDsd then s!"PASS (unbounded {p.ntruType.name} ∀ β ∈ [2, 2n], ∀ k ∈ [1, n])" else "SKIP/BELOW"}"
          if opts.withHybrid then
            IO.println s!"  NTRU Hybrid  : {if okHyb then s!"PASS (unbounded ∀ ζ ≤ n, H_∞ ≥ {Interval.formatRat hSplitBits 3}b, guessScale={Interval.formatRat guessScale 2}, rot={useRingRot}, quantum={qEff})" else "FAIL"}"
          if opts.ntruWithBabai then
            IO.println s!"  NTRU Babai   : {if okBabai then s!"PASS (unbounded η=1 Babai ∀ ζ ≤ n, H_∞ ≥ {Interval.formatRat hSplitBits 3}b, guessScale={Interval.formatRat guessScale 2}, rot={useRingRot}, quantum={qEff})" else "FAIL"}"
          if opts.withMITM then
            IO.println s!"  NTRU MITM/Sup: {if okMitm then s!"PASS (exact support + May21 Rep-0, quantum={qEff})" else "FAIL"}"
          if okPre && okUsvp && okBdd && okHyb && okBabai && okMitm then
            IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitNTRUUnboundedCertificate p mEff bits false true okDsd 16 certPrec opts.withHybrid opts.withMITM qEff opts.ntruMitmHybrid opts.ntruWithBabai
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
  | "certify-sis" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-sis requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let p := opts.sisParams
        let mEff : RedCostModel :=
          if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
        let qEff : Bool := opts.quantum || mEff.isQuantum
        let splitUseD4f : Bool := !opts.noD4f
        let normStr := match p.norm with | .l2 => "ℓ₂" | .linf => "ℓ_∞"
        let (regime, okBase) :=
          match p.norm with
          | .l2 =>
            if p.lengthBound > (p.q : Rat) then
              ("Large-Norm Euclidean SIS (exact finite-cube Chernoff over Fin nQ → ZMod q)",
               SIS.certifyLargeNormUnbounded p mEff bits (99 / 100) 16 certPrec)
            else if opts.provableCert then
              (s!"Provable GH-Free & GSA-Free Blichfeldt–Stirling / Mordell Euclidean SIS ({if opts.unboundedM then "∀ d" else "d ≤ m"})",
               SIS.certifyEuclideanProvableUnbounded p mEff bits opts.unboundedM 16 certPrec)
            else
              (s!"Euclidean SIS (∀ β ≥ 2, {if opts.unboundedM then "∀ d ≥ max(n+1, β) [unbounded-m]" else s!"∀ d ∈ [max(n+1, β), {p.effectiveM}]"})",
               SIS.certifyEuclideanUnbounded p mEff bits opts.unboundedM 16 certPrec)
          | .linf =>
            if opts.provableCert then
              ("Provable GH-Free & GSA-Free Blichfeldt–Stirling / Mordell Infinity (ℓ_∞) SIS (∀ β ≥ 2, ∀ ζ < m - n)",
               SIS.certifyInfinityProvableUnbounded p mEff bits (99 / 100) 16 certPrec)
            else if opts.useLGSA then
              ("Infinity (ℓ_∞) SIS under LGSA (∀ β ≥ 2, ∀ ζ < m - n, Dilithium q-ary plateau)",
               SIS.certifyInfinityLGSAUnbounded p mEff bits (99 / 100) 16 certPrec)
            else
              ("Infinity (ℓ_∞) SIS (∀ β ≥ 2, ∀ ζ < m - n under GSA)",
               SIS.certifyInfinityUnbounded p mEff bits (99 / 100) 16 certPrec)
        let okWagner : Bool :=
          if p.norm == .linf && opts.withWagner then
            SIS.certifyWagnerSISUnbounded p bits qEff certPrec
          else true
        let okSplit : Bool :=
          if p.norm == .linf && opts.withSplitSieve then
            SIS.certifySplitSieveUnbounded p mEff bits splitUseD4f 16 certPrec qEff
          else true
        let qTag := if qEff then "QUANTUM UNBOUNDED" else "UNBOUNDED"
        IO.println s!"{qTag} SIS Certified Check ({mEff.name}, ≥ 2^{Interval.formatRat bits 2}):"
        IO.println s!"  Instance     : {if p.tag.isEmpty then "custom" else p.tag} (n={p.n}, q={p.q}, m={p.effectiveM}, bound={Interval.formatRat p.lengthBound 2}, norm={normStr})"
        IO.println s!"  Regime       : {regime}"
        if p.norm == .linf && opts.withWagner then
          IO.println s!"  Wagner-SIS∞  : {if okWagner then s!"PASS (unbounded ∀ r ≥ 1, quantum={qEff})" else "FAIL"}"
        if p.norm == .linf && opts.withSplitSieve then
          IO.println s!"  Split-Sieve  : {if okSplit then s!"PASS (unbounded ∀ β ≥ 2, ∀ k₁, ∀ t ∈ [1,4], d4f={splitUseD4f}, quantum={qEff})" else "FAIL"}"
        if okBase && okWagner && okSplit then
          IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitSISUnboundedCertificate p mEff bits opts.provableCert opts.unboundedM (99 / 100) 16 certPrec opts.useLGSA (p.norm == .linf && opts.withWagner) (p.norm == .linf && opts.withSplitSieve) qEff splitUseD4f
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status       : REJECTED"
          return 2
  | "lwr" :: subcmd :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      if subcmd.toLower == "sinc" || subcmd.toLower == "lwr_dual_sinc" then
        let res := LWR.estimateLWRDualSinc opts.lwrParams opts.model
        let s := summarizeLWRDualSinc res
        if opts.jsonOutput then IO.println (attackToJson s)
        else IO.println (EstimateReport.formatSummary s)
        return 0
      else
      match parseLWRMode opts with
      | .error e => IO.eprintln s!"Error: {e}"; return 1
      | .ok mode =>
        let rep :=
          match subcmd.toLower with
          | "rough" => estimateLWRRough opts.lwrParams mode
          | "full" => estimateLWRFull opts.lwrParams mode opts.model opts.withHybrid defaultPrec opts.maxMem
          | "tight" => estimateLWRTight opts.lwrParams mode opts.model opts.simulator defaultPrec opts.maxMem
          | _ => estimateLWRRough opts.lwrParams mode
        if subcmd.toLower != "rough" && subcmd.toLower != "full" && subcmd.toLower != "tight" then
          IO.eprintln s!"Unknown lwr subcommand '{subcmd}'. Use `lwr rough`, `lwr full`, `lwr tight`, or `lwr sinc`."
          return 1
        if opts.jsonOutput then IO.println (lwrReportToJson rep)
        else printLWRReport rep
        return (if rep.reduction.valid then 0 else 2)
  | "rough" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let rep := estimateRough opts.params
      if opts.jsonOutput then IO.println (reportToJson rep)
      else printReport rep
      return 0
  | "quantum" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let pEff := opts.hints.applyToParams opts.params
      let rep := estimateQuantum pEff opts.withHybrid defaultPrec opts.maxMem opts.tightSearch opts.simulator opts.qram opts.maxDepthLog2
      if opts.jsonOutput then IO.println (reportToJson rep)
      else printReport rep
      return 0
  | "full" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let pEff := opts.hints.applyToParams opts.params
      let rep :=
        if opts.quantum then estimateQuantum pEff opts.withHybrid defaultPrec opts.maxMem opts.tightSearch opts.simulator opts.qram opts.maxDepthLog2
        else estimateFull pEff opts.model opts.withHybrid defaultPrec opts.maxMem
      if opts.jsonOutput then IO.println (reportToJson rep)
      else printReport rep
      return 0
  | "tight" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      let pEff := opts.hints.applyToParams opts.params
      let rep := estimateTight pEff opts.model opts.simulator defaultPrec opts.maxMem opts.memCostExp
      if opts.jsonOutput then IO.println (reportToJson rep)
      else printReport rep
      return 0
  | "attack" :: atk :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      if atk.toLower == "dual_sieve_check" then
        let matzovRes := Dual.estimateMatzov opts.params opts.model
        let diag := DualProvable.checkDualSieveRegime opts.params matzovRes
        let cov := DualProvable.analyzeDualCovariance opts.params matzovRes
        IO.println (EstimateReport.formatSummary (summarizeMatzov matzovRes (some diag)))
        IO.println (formatDualSieveDiagnostic diag)
        IO.println (formatDualCovAnalysis cov)
        return 0
      if atk.toLower == "dual_cov" then
        let pH := opts.hints.applyToParams opts.params
        let matzovRes := Dual.estimateMatzov pH opts.model defaultPrec opts.simulator opts.grover opts.maxMem
        let cov := DualProvable.analyzeDualCovariance pH matzovRes
        IO.println (EstimateReport.formatSummary (summarizeMatzov matzovRes none))
        IO.println (formatDualCovAnalysis cov)
        return 0
      let effModel := match opts.model, opts.maxDepthLog2 with
        | .QEnum _, some md => RedCostModel.QEnum (some md)
        | m, _ => m
      let pH := opts.hints.applyToParams opts.params
      let summary : Except String AttackSummary :=
        match atk.toLower with
        | "usvp" =>
          if !opts.hints.isEmpty then
            let u := PrimalUSVP.estimateWithHints opts.params opts.hints effModel
            .ok (applyMemAccessPenalty effModel u.beta opts.memCostExp { summarizeUSVP u with name := "usvp_hints" })
          else
            let u := estimateUSVPWithSimulator opts.params opts.simulator effModel
            .ok (applyMemAccessPenalty effModel u.beta opts.memCostExp (summarizeUSVP u))
        | "hints" | "ddgr20" =>
          .ok { summarizeUSVP (PrimalUSVP.estimateWithHints opts.params opts.hints opts.model) with name := "usvp_hints" }
        | "df_hints" | "hmspr23" | "ineq_hints" =>
          let kIneq := opts.hints.ineqHints
          .ok (summarizeDFHints (PrimalUSVP.estimateDFHints opts.params kIneq
            opts.hints.ineqCorrectProb opts.hints.ineqThreshold opts.faultProb true effModel defaultPrec))
        | "gvvw17" | "qhybrid" | "binerr_hybrid" =>
          let isQ := opts.quantum || opts.grover || effModel.isQuantum
          let mUse := if isQ && effModel == .MATZOV then RedCostModel.ChaLoy21 else effModel
          let tag := if isQ then "qgvvw17" else "gvvw17"
          .ok (summarizeGvVW17 (PrimalHybrid.estimateGvVW17 pH mUse isQ (!isQ) defaultPrec opts.maxMem) tag)
        | "bdd" => .ok (summarizeHybrid (estimateBDDWithSimulator pH opts.simulator opts.model))
        | "two_step_bdd" | "two_step" => .ok (summarizeTwoStep (TwoStep.estimateTwoStep pH opts.model opts.simulator))
        | "qtwo_step_bdd" | "qtwo_step" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok { summarizeTwoStep (TwoStep.estimateTwoStep pH qm opts.simulator) with name := "qtwo_step_bdd" }
        | "two_step_lb" => .ok (summarizeTwoStepLB (TwoStep.estimateTwoStepLowerBound pH false opts.model))
        | "two_step_lb_d4f" => .ok (summarizeTwoStepLB (TwoStep.estimateTwoStepLowerBound pH true opts.model))
        | "module_bkz" | "mbkz" =>
          let cEff := opts.conductor.getD (if pH.ringDegree > 1 then 2 * pH.ringDegree else 16)
          .ok (summarizeModuleBKZ pH cEff opts.model)
        | "bdd_hybrid" => .ok (summarizeHybrid (PrimalHybrid.estimateHybrid pH false false opts.model))
        | "bdd_mitm_hybrid" => .ok (summarizeHybrid (PrimalHybrid.estimateHybrid pH true true opts.model))
        | "block_hybrid" => .ok (summarizeHybrid (PrimalHybrid.estimateBlockHybrid pH false false opts.model defaultPrec opts.maxMem))
        | "block_mitm" => .ok (summarizeHybrid (PrimalHybrid.estimateBlockHybrid pH true false opts.model defaultPrec opts.maxMem))
        | "block_meet_lwe" | "bmlwe" => .ok (summarizeHybrid (PrimalHybrid.estimateBlockMeetLWE pH true false opts.model defaultPrec opts.maxMem))
        | "qblock_hybrid" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok (summarizeHybrid (PrimalHybrid.estimateBlockHybrid pH false true qm defaultPrec opts.maxMem))
        | "qblock_meet_lwe" | "qbmlwe" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok (summarizeHybrid (PrimalHybrid.estimateBlockMeetLWE pH true true qm defaultPrec opts.maxMem))
        | "restricted_svp" | "rsvp" => .ok (summarizeRestrictedSVP (PrimalHybrid.estimateRestrictedSVP pH effModel defaultPrec opts.maxMem))
        | "slicer_hybrid" | "slicer" | "batch_cvp" => .ok (summarizeSlicerHybrid (PrimalHybrid.estimateSlicerHybrid pH effModel defaultPrec opts.maxMem))
        | "spectral_lwe" | "kikuchi" => .ok (summarizeSpectralSparse (DualProvable.estimateSpectralSparseLWE pH defaultPrec))
        | "cool_cruel" | "cc_dual" => .ok (summarizeCoolCruel (Dual.estimateCoolCruelDual pH effModel defaultPrec opts.maxMem))
        | "smooth_qrlwe" | "kim26" => .ok (summarizeSmoothQRLWE (Simulator.estimateSmoothQRLWE pH defaultPrec))
        | "primal_meet_lwe" | "pmlwe" => .ok (summarizePrimalMeetLWE (PrimalHybrid.estimatePrimalMeetLWE pH opts.model defaultPrec opts.maxMem false false true))
        | "rot_primal_meet_lwe" | "rpmlwe" => .ok (summarizePrimalMeetLWE (PrimalHybrid.estimatePrimalMeetLWE pH opts.model defaultPrec opts.maxMem true false true) "rot_primal_meet_lwe")
        | "qrot_primal_meet_lwe" | "qrpmlwe" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          let tag := if opts.qram then "qrot_primal_meet_lwe" else "qrot_primal_meet_lwe_noqram"
          .ok (summarizePrimalMeetLWE (PrimalHybrid.estimatePrimalMeetLWE pH qm defaultPrec opts.maxMem true true opts.qram) tag)
        | "two_step_egv" | "ts_egv" => .ok (summarizeTwoStepEnhancedHybrid (TwoStep.estimateTwoStepEnhancedHybrid pH opts.model defaultPrec false))
        | "qtwo_step_egv" | "qts_egv" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok { summarizeTwoStepEnhancedHybrid (TwoStep.estimateTwoStepEnhancedHybrid pH qm defaultPrec true) with name := "qtwo_step_egv" }
        | "galois_module" | "galois" =>
          let gEff := max 2 pH.galoisOrder
          .ok (summarizeGaloisModule pH gEff opts.model)
        | "ideal_rep_bdd" | "rep_bdd" | "qx26" =>
          let gEff := max 2 pH.galoisOrder
          .ok (summarizeIdealRepBDD (Simulator.estimateIdealRepBDD pH gEff effModel defaultPrec))
        | "kcov_rlwe" | "kcov" | "bka26" =>
          .ok (summarizeKCovRLWE (Simulator.estimateKCovRLWE pH defaultPrec))
        | "split_sieve" | "ram26" =>
          .ok (summarizeSplitSieve (Simulator.estimateSplitSieve pH opts.linfBound opts.useD4f defaultPrec))
        | "dual_enum" | "ejk20" =>
          .ok (summarizeDualEnum (Dual.estimateDualEnum pH effModel defaultPrec opts.maxMem))
        | "dual_hybrid_arb" | "bllwz21" =>
          .ok (summarizeDualHybridArb (Dual.estimateDualHybridArb pH effModel defaultPrec opts.maxMem))
        | "dual_meet_lwe" | "bllw22" | "dmlwe" =>
          .ok (summarizeDualMeetLWE (Dual.estimateDualMeetLWE pH effModel defaultPrec opts.maxMem))
        | "km21_lsh_mitm" | "km21" | "lsh_mitm" =>
          .ok (summarizeKM21LSH (Guess.estimateKM21LSH pH defaultPrec opts.maxMem))
        | "lsf_tradeoff" | "kl21" =>
          let u := PrimalUSVP.estimate pH (.ADPS16 .classical) none defaultPrec
          .ok (summarizeLSFTradeoff (computeLSFTradeoff u.beta u.d opts.maxMem defaultPrec))
        | "qram_sieve" | "chkls24" =>
          let u := PrimalUSVP.estimate pH (.ADPS16 .classical) none defaultPrec
          let qCap := if !opts.qram then some (0 : Rat) else opts.maxQram
          .ok (summarizeQRAMSieve (computeQRAMSieveTradeoff u.beta u.d qCap defaultPrec))
        | "dual_coding" | "cmst25" =>
          .ok (summarizeDualCoding (Dual.estimateDualCoding pH effModel defaultPrec opts.maxMem))
        | "mprimal_sim" | "mbkz_sim" | "mbkz_primal" =>
          let cEff := opts.conductor.getD (if pH.ringDegree > 1 then 2 * pH.ringDegree else 16)
          .ok (summarizeModulePrimalSim (Simulator.estimateModulePrimalSim pH cEff effModel 8 defaultPrec))
        | "wang24_pnjbkz" | "wang24" =>
          .ok (summarizeWang24PnJBKZ (Simulator.estimateWang24PnJBKZ pH (opts.simJump.getD 0) effModel defaultPrec))
        | "multi_ct" | "multict" | "b22" | "lw21" =>
          .ok (summarizeMultiCiphertext (PrimalHybrid.estimateMultiCiphertext pH opts.log2Targets effModel defaultPrec))
        | "arora_steiner" | "steiner24" | "gb_steiner" =>
          .ok (summarizeSteinerGB (AroraGB.estimateSteinerGB pH 2 defaultPrec))
        | "refined_usvp" | "dpt25" | "beta_usvp" =>
          .ok (summarizeRefinedUSVP (PrimalUSVP.estimateRefinedUSVP pH effModel 8 none defaultPrec))
        | "dual_exact_enum" | "bm23" =>
          .ok (summarizeDualExactEnum (Dual.estimateDualExactEnum pH opts.model defaultPrec opts.maxMem))
        | "qaug_dual" | "as22" =>
          let qm := if opts.model == .MATZOV then RedCostModel.BCSS23 else opts.model
          .ok (summarizeQAugDual (Dual.estimateQAugDual pH qm opts.qram defaultPrec opts.maxMem))
        | "dual_provable_proj" | "qtwx26" | "proj_dual" =>
          .ok (summarizeProvableDualProj (DualProvable.estimateProvableDualProj pH true opts.model defaultPrec))
        | "dual_provable_proj_alg1" =>
          .ok (summarizeProvableDualProj (DualProvable.estimateProvableDualProj pH false opts.model defaultPrec))
        | "too_many_hints" | "mn23" | "lll_hints" =>
          .ok (summarizeTooManyHints (PrimalUSVP.estimateTooManyHints opts.params opts.hints effModel defaultPrec))
        | "slide_rlb" | "li25" =>
          .ok (summarizeSlideRLB (Simulator.estimateSlideRLB pH defaultPrec))
        | "wagner_sis" | "del25" =>
          .ok (summarizeWagnerSIS (Simulator.estimateWagnerSIS pH opts.linfBound defaultPrec))
        | "module_enum" | "kls25" =>
          .ok (summarizeModuleEnum (Simulator.estimateModuleEnum pH defaultPrec))
        | "gv_batched" | "batched_gv" | "pv25" =>
          .ok (summarizeBatchedGV (PrimalHybrid.estimateBatchedGV pH effModel defaultPrec opts.maxMem))
        | "subfield_ntru" | "subfield" => .ok (summarizeSubfieldAttack pH opts.model)
        | "ntru_fatigue" | "dsd" | "dvw21" => .ok (summarizeNTRUFatigue (Simulator.estimateNTRUFatigue pH effModel defaultPrec))
        | "prob_usvp" | "pv21" => .ok (summarizeProbUSVP (PrimalUSVP.estimateProbUSVP pH effModel opts.maxBeta defaultPrec))
        | "drop_and_solve" | "ds" => .ok (summarizeHybrid (PrimalHybrid.estimateDropAndSolve pH false false opts.grover opts.model defaultPrec opts.maxMem))
        | "edrop_and_solve" | "eds" => .ok (summarizeHybrid (PrimalHybrid.estimateDropAndSolve pH false true opts.grover opts.model defaultPrec opts.maxMem))
        | "egv" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH false false true opts.grover opts.model defaultPrec opts.maxMem))
        | "gv" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH false false false opts.grover opts.model defaultPrec opts.maxMem))
        | "ehg" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH true true true opts.grover opts.model defaultPrec opts.maxMem))
        | "ehg_unbal" | "rot_primal_mitm" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH true true true opts.grover opts.model defaultPrec opts.maxMem true))
        | "hg" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH true true false opts.grover opts.model defaultPrec opts.maxMem))
        | "qegv" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH false false true true opts.model defaultPrec opts.maxMem))
        | "qehg" => .ok (summarizeHybrid (PrimalHybrid.estimateEnhancedHybrid pH true false true true opts.model defaultPrec opts.maxMem))
        | "dual" => .ok (summarizeDual (estimateDualWithSimulator pH opts.simulator opts.model))
        | "dual_hybrid" | "matzov" => .ok (summarizeMatzov (Dual.estimateMatzov pH opts.model defaultPrec opts.simulator opts.grover opts.maxMem))
        | "qdual_hybrid" | "qmatzov" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok { summarizeMatzov (Dual.estimateMatzov pH qm defaultPrec opts.simulator true opts.maxMem) with name := "qdual_hybrid" }
        | "rot_dual_hybrid" => .ok (summarizeRotDual (Dual.estimateRotDualHybrid pH opts.model))
        | "dual_mitm_fhe" | "fhe_dual" => .ok (summarizeFHEHybridDual (Dual.estimateFHEHybridDual pH opts.model defaultPrec opts.maxMem false))
        | "rot_dual_mitm_fhe" | "rfhe_dual" => .ok (summarizeFHEHybridDual (Dual.estimateFHEHybridDual pH opts.model defaultPrec opts.maxMem true) "rot_dual_mitm_fhe")
        | "dual_ms_lsc" | "ms_lsc" => .ok (summarizeDualMSLSC (Dual.estimateDualMSLSC pH opts.smallSecretMod opts.model defaultPrec opts.simulator opts.grover false opts.maxMem))
        | "rot_dual_ms_lsc" | "rms_lsc" => .ok (summarizeDualMSLSC (Dual.estimateDualMSLSC pH opts.smallSecretMod opts.model defaultPrec opts.simulator opts.grover true opts.maxMem) "rot_dual_ms_lsc")
        | "qdual_ms_lsc" | "qms_lsc" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok (summarizeDualMSLSC (Dual.estimateDualMSLSC pH opts.smallSecretMod qm defaultPrec opts.simulator true false opts.maxMem) "qdual_ms_lsc")
        | "qrot_dual_ms_lsc" | "qrms_lsc" =>
          let qm := if opts.model == .MATZOV then RedCostModel.ChaLoy21 else opts.model
          .ok (summarizeDualMSLSC (Dual.estimateDualMSLSC pH opts.smallSecretMod qm defaultPrec opts.simulator true true opts.maxMem) "qrot_dual_ms_lsc")
        | "dual_provable" => .ok (summarizeProvableDual (DualProvable.estimateProvableDual pH false none opts.model))
        | "dual_provable_ms" => .ok (summarizeProvableDual (DualProvable.estimateProvableDual pH true opts.smallSecretMod opts.model))
        | "dual_provable_lams" | "lams" => .ok (summarizeProvableDualLaMS (DualProvable.estimateProvableDualLaMS pH opts.smallSecretMod opts.model))
        | "dual_provable_fft" => .ok (summarizeProvableDualFFT (DualProvable.estimateProvableDualFFT pH opts.smallSecretMod opts.model))
        | "bkw" | "coded-bkw" => .ok (summarizeBKW (CodedBKW.estimate pH))
        | "bkw_sieve" | "coded-bkw-sieve" => .ok (summarizeBKWSieve (CodedBKW.estimateWithSieving pH defaultPrec opts.maxMem))
        | "kf15_bkw" | "kf15" | "lazy_bkw" => .ok (summarizeKF15BKW (CodedBKW.estimateKF15 pH defaultPrec opts.maxMem))
        | "q_bkw" | "qbkw" | "quantum-bkw" => .ok (summarizeQuantumBKW (CodedBKW.estimateQuantum pH opts.qram (99 / 100) defaultPrec))
        | "arora-gb" | "gb" => .ok (summarizeGB (AroraGB.estimate pH))
        | "cfr_algebraic" | "cfr26" => .ok (summarizeCFRAlgebraic (AroraGB.estimateCFRAlgebraic pH 2 defaultPrec))
        | "may21_mitm" | "rep0" => .ok (summarizeMay21 (Guess.estimateMay21Rep0 pH defaultPrec opts.maxMem))
        | "may21_rep1" | "rep1" => .ok (summarizeMay21Rep1 (Guess.estimateMay21Rep1 pH defaultPrec opts.maxMem))
        | "em23_mitm" | "em23" => .ok (summarizeEM23 (Guess.estimateEM23 pH opts.maxMem defaultPrec))
        | "dissection_bkw" | "ehkms18" => .ok (summarizeDissectionBKW (CodedBKW.estimateDissectionBKW pH opts.maxMem opts.quantum defaultPrec))
        | "geom_hints" | "dghk23" | "cjc25" =>
          .ok (summarizeGeomHints (PrimalUSVP.estimateGeomHints opts.params opts.hints effModel opts.maxBeta defaultPrec))
        | "twisted_phs" | "phs19" | "br20" | "blnr22" =>
          .ok (summarizeTwistedPHS (Simulator.estimateTwistedPHS opts.params opts.quantum effModel defaultPrec))
        | "mw_dual" | "mw18" | "msw24" =>
          .ok (summarizeMWDual (Dual.estimateMWDual pH effModel opts.simulator defaultPrec))
        | "qmaxdepth_sieve" | "maxdepth_sieve" | "kim24" =>
          let uBase := PrimalUSVP.estimate pH RedCostModel.MATZOV opts.maxBeta defaultPrec
          let (bTgt, dTgt) := if uBase.found then (uBase.beta, uBase.d) else (max 40 (pH.n / 2), pH.n + 1)
          let depthD := opts.maxDepthLog2.getD 64
          .ok (summarizeMaxDepthQuantumSieve (computeMaxDepthQuantumSieve bTgt dTgt opts.model depthD defaultPrec))
        | "gnr_enum" | "gnr10" | "extreme_pruning" =>
          let simUsed := if opts.simulator == .gsa then SimulatorKind.cn11 else opts.simulator
          .ok (summarizeGNREnum (Simulator.estimateGNRExtremePruning pH simUsed opts.simBeta defaultPrec))
        | "poly_lwe_weak" | "civ16" | "peikert16" =>
          .ok (summarizeWeakPolyLWE (Simulator.estimateWeakPolyLWE opts.params opts.polyConstB opts.evalRoot defaultPrec))
        | "mlwe_rank_tradeoff" | "ad17" | "bjrw20" =>
          .ok (summarizeMLWERankTradeoff (estimateMLWERankTradeoff pH effModel defaultPrec))
        | "dual_provable_gen_fft" | "lww26_gen" | "2026/2186" =>
          let mEff := if opts.model == .MATZOV then RedCostModel.BDGL16 else effModel
          .ok (summarizeProvableDualGenFFT (DualProvable.estimateProvableDualGenFFT pH mEff defaultPrec))
        | "renyi_loss" | "renyi" | "prest17" | "blrsss15" =>
          let qLog2 := if opts.log2Targets == 40 then (64 : Rat) else opts.log2Targets
          .ok (summarizeRenyiTightening (estimateRenyiTightening pH opts.renyiPrec qLog2 effModel defaultPrec))
        | "class_group_rlwe" | "knospe26" | "cdpr16" =>
          .ok (summarizeClassGroupRLWE (Simulator.estimateClassGroupRLWE opts.params opts.conductor opts.quantum defaultPrec))
        | _ => .error s!"Unknown attack: {atk}"
      match summary with
      | .error e => IO.eprintln s!"Error: {e}"; return 1
      | .ok s =>
        if opts.jsonOutput then IO.println (attackToJson s)
        else IO.println (EstimateReport.formatSummary s)
        return 0
  | "simulate" :: simStr :: rest =>
    if simStr.toLower == "mbkz" || simStr.toLower == "mbkzsim" then
      match parseFlags rest {} with
      | .error e => IO.eprintln s!"Error: {e}"; return 1
      | .ok opts =>
        let d := opts.simD.getD (opts.params.n + 1)
        let beta := opts.simBeta.getD 40
        let cEff := opts.conductor.getD (if opts.params.ringDegree > 1 then 2 * opts.params.ringDegree else 16)
        let dK := max 1 (Simulator.eulerPhiCyclo cEff)
        let xiI := Interval.point opts.simXi
        let tauOpt := opts.simTau.map Interval.point
        let prof := Simulator.mbkzProfile d opts.params.n opts.params.q beta cEff xiI tauOpt 8
        let totLogVol := Simulator.profileLogVol prof
        let totLog2SqVol := Interval.scaleNonneg 2 totLogVol
        IO.println s!"Simulator : mBKZSim_K (c={cEff}, d_K={dK}, ρ={prof.size}, d={d}, n={opts.params.n}, q={opts.params.q}, β={beta})"
        IO.println s!"sum_ln_r  : {Interval.formatRat totLog2SqVol.mid 6} [{Interval.formatRat totLog2SqVol.lo 6}, {Interval.formatRat totLog2SqVol.hi 6}]"
        let log2Entries := prof.toList.map fun x =>
          let log2PerQ := Interval.divPos (Interval.scaleNonneg (2 / (dK : Rat)) x) Interval.ln2
          Interval.formatRat log2PerQ.mid 2
        IO.println s!"log2_r_K  : [{String.intercalate ", " log2Entries}]"
        return 0
    else
    match parseSimulator simStr with
    | none => IO.eprintln s!"Unknown simulator: {simStr}"; return 1
    | some sim =>
      match parseFlags rest {} with
      | .error e => IO.eprintln s!"Error: {e}"; return 1
      | .ok opts =>
        let d := opts.simD.getD (opts.params.n + 1)
        let beta := opts.simBeta.getD 40
        let xiI := Interval.point opts.simXi
        let tauOpt := opts.simTau.map Interval.point
        let effJump := opts.simJump.getD 4
        let simUsed : SimulatorKind := match sim with
          | .pnjBkz _ => .pnjBkz effJump
          | _ => sim
        let prof := match simUsed with
          | .gsa => Simulator.gsaProfile d opts.params.n opts.params.q beta xiI tauOpt
          | .zgsa => Simulator.zgsaProfile d opts.params.n opts.params.q beta xiI tauOpt
          | .lgsa => Simulator.lgsaProfile d opts.params.n opts.params.q beta xiI tauOpt
          | .cn11 => Simulator.cn11Profile d opts.params.n opts.params.q beta xiI tauOpt 8 opts.simDual
          | .cn11Nq => Simulator.cn11NqProfile d opts.params.n opts.params.q beta xiI tauOpt defaultPrec 8 opts.simDual
          | .pnjBkz j => Simulator.pnjBkzProfile d opts.params.n opts.params.q beta (max 1 j) xiI tauOpt 8 opts.simDual
          | .liNguyen => Simulator.liNguyenProfile d opts.params.n opts.params.q beta xiI tauOpt
          | .sdbkz => Simulator.sdbkzProfile d opts.params.n opts.params.q beta xiI tauOpt
          | .bsw18 => Simulator.bsw18Profile d opts.params.n opts.params.q beta xiI tauOpt 16 8 opts.simDual
        let totLogVol := Simulator.profileLogVol prof
        let totLog2SqVol := Interval.scaleNonneg 2 totLogVol
        IO.println s!"Simulator : {simUsed.name} (d={d}, n={opts.params.n}, q={opts.params.q}, β={beta})"
        IO.println s!"sum_ln_r  : {Interval.formatRat totLog2SqVol.mid 6} [{Interval.formatRat totLog2SqVol.lo 6}, {Interval.formatRat totLog2SqVol.hi 6}]"
        let log2Entries := prof.toList.map fun x =>
          let log2Sq := Interval.divPos (Interval.scaleNonneg 2 x) Interval.ln2
          Interval.formatRat log2Sq.mid 2
        IO.println s!"log2_r    : [{String.intercalate ", " log2Entries}]"
        return 0
  | "certify-twostep" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-twostep requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 24
        let okBB := checkBlockBinaryFreeHints opts.params opts.model bits opts.unboundedCert (opts.quantum || opts.model.isQuantum) (opts.maxBeta.getD maxBetaGlobal) (opts.maxSvp.getD 120) 16
        if !okBB then
          IO.println s!"Two-Step Lower-Bound Certified Check (2024/067 Alg. 4, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println "  Free Hints   : FAIL (.blockBinary reduced instance below target)"
          IO.println "  Status       : REJECTED"
          return 2
        let effUseD4f := opts.useD4f || TwoStep.modelUsesD4f opts.model
        let lbRes := TwoStep.estimateTwoStepLowerBound opts.params effUseD4f opts.model certPrec
        let allBeta1WitnessOpt :=
          if opts.unboundedCert then
            match TwoStep.buildTwoStepAllBeta1Witness opts.params bits effUseD4f opts.model certPrec with
            | some (mCut, segs3, tailDs) =>
              if TwoStep.certifyTwoStepAllBeta1 opts.params mCut segs3 tailDs bits effUseD4f opts.model certPrec then
                some (mCut, segs3.length, tailDs - 1, tailDs)
              else none
            | none => none
          else none
        let unbWitnessOpt :=
          if opts.unboundedCert && allBeta1WitnessOpt.isNone then
            match TwoStep.buildTwoStepUnboundedWitness opts.params bits effUseD4f opts.model certPrec with
            | some (mCut, segs, tailB, tailDs) =>
              if TwoStep.certifyTwoStepTrulyUnbounded opts.params mCut segs tailB tailDs bits effUseD4f opts.model certPrec then
                some (mCut, segs.length, tailB, tailDs)
              else none
            | none => none
          else none
        match allBeta1WitnessOpt <|> unbWitnessOpt with
        | some (mCut, nSegs, tailB, tailDs) =>
          let beta1Tag := if allBeta1WitnessOpt.isSome then ", ∀ beta1 ≥ 2" else ""
          IO.println s!"UNBOUNDED Two-Step Lower-Bound Certified Check (2024/067 Alg. 4, ∀ m ≥ 1, ∀ bp ≥ 2{beta1Tag}, d4f={effUseD4f}, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Witness      : {nSegs} m-blocks + tail m ≥ {mCut} (β_stop={tailB}, d_svp={tailDs}), LB ≈ 2^{Interval.formatRat lbRes.ropLog2.lo 2}"
          IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitTwoStepUnboundedCertificate opts.params lbRes.mOpt tailB tailDs bits effUseD4f opts.model certPrec
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        | none =>
          -- Account for certified-interval rounding slack around the Float witness
          let cands : List (Nat × Nat) :=
            if !lbRes.found then []
            else
              let b0 := lbRes.betaOpt
              let d0 := lbRes.dSvp
              let slopeQ := TwoStep.coreSvpSlopeOf opts.model
              let dTgt := if slopeQ > 0 then max 41 (Interval.ratCeil (max 0 (bits / slopeQ))).toNat else d0
              [ (b0, d0), (b0, d0 - 1)
              , (if b0 > 40 then b0 - 1 else 40, d0 - 1)
              , (if b0 > 40 then b0 - 1 else 40, d0 - 2)
              , (if b0 > 41 then b0 - 2 else 40, d0 - 2)
              , (b0 + 1, d0 - 1), (b0 + 1, d0 - 2)
              , (b0, max 41 dTgt)
              , (if b0 > 40 then b0 - 1 else 40, max 41 dTgt)
              , (if b0 > 41 then b0 - 2 else 40, max 41 dTgt)
              , (b0, max 41 (dTgt + 1)) ].eraseDups
          let hitOpt := cands.find? fun (b, ds) =>
            if opts.unboundedCert then
              TwoStep.certifyTwoStepAllBpUnbounded opts.params lbRes.mOpt b ds bits effUseD4f opts.model certPrec ||
              TwoStep.certifyTwoStepLowerBoundUnbounded opts.params lbRes.mOpt b ds bits effUseD4f opts.model certPrec
            else
              TwoStep.certifyTwoStepLowerBound opts.params lbRes.mOpt b ds bits effUseD4f opts.model certPrec
          match hitOpt with
          | some (wBeta, wDs) =>
            let allBpOk := opts.unboundedCert &&
              TwoStep.certifyTwoStepAllBpUnbounded opts.params lbRes.mOpt wBeta wDs bits effUseD4f opts.model certPrec
            let hdr :=
              if allBpOk then "UNBOUNDED Two-Step Lower-Bound Certified Check (2024/067 Alg. 4, ∀ bp ≥ 2"
              else if opts.unboundedCert then "UNBOUNDED Two-Step Lower-Bound Certified Check (2024/067 Alg. 4, ∀ bp ≥ β_stop+1"
              else "Two-Step Lower-Bound Certified Check (2024/067 Alg. 4"
            IO.println s!"{hdr}, d4f={effUseD4f}, ≥ 2^{Interval.formatRat bits 2}):"
            IO.println s!"  Witness      : m={lbRes.mOpt}, β_stop={wBeta}, d_svp={wDs}, LB ≈ 2^{Interval.formatRat lbRes.ropLog2.lo 2}"
            IO.println (if opts.unboundedCert then "  Status       : CERTIFIED UNBOUNDED (PASS)" else "  Status       : CERTIFIED (PASS)")
            match opts.emitCertPath with
            | some path =>
              let src :=
                if opts.unboundedCert then
                  Certificate.emitTwoStepUnboundedCertificate opts.params lbRes.mOpt wBeta wDs bits effUseD4f opts.model certPrec
                else
                  Certificate.emitTwoStepLBCertificate opts.params lbRes.mOpt wBeta wDs bits effUseD4f opts.model certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          | none =>
            IO.println s!"Two-Step Lower-Bound Certified Check (2024/067 Alg. 4, d4f={effUseD4f}, ≥ 2^{Interval.formatRat bits 2}):"
            IO.println s!"  Witness      : m={lbRes.mOpt}, β_stop={lbRes.betaOpt}, d_svp={lbRes.dSvp}, LB ≈ 2^{Interval.formatRat lbRes.ropLog2.lo 2}"
            IO.println "  Status       : REJECTED"
            return 2
  | "certify-hints" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-hints requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let fastHints := decide (0 < opts.model.linearSlopeLower) && opts.model.progCGuard certPrec
        let semUnbD :=
          if fastHints then PrimalUSVP.certifyHintsSemanticTrulyUnbounded opts.params opts.hints opts.model bits true 16 certPrec
          else PrimalUSVP.certifyHintsSemanticAllModelsTrulyUnbounded opts.params opts.hints opts.model bits true 16 certPrec
        let semBndD := if semUnbD then false else
          if fastHints then PrimalUSVP.certifyHintsSemanticTrulyUnbounded opts.params opts.hints opts.model bits false 16 certPrec
          else PrimalUSVP.certifyHintsSemanticAllModelsTrulyUnbounded opts.params opts.hints opts.model bits false 16 certPrec
        let legUnbD := if !fastHints || semUnbD || semBndD then false else
          PrimalUSVP.certifyHintsLowerBoundTrulyUnbounded opts.params opts.hints opts.model bits true 16 certPrec
        let legBndD := if !fastHints || semUnbD || semBndD || legUnbD then false else
          PrimalUSVP.certifyHintsLowerBoundTrulyUnbounded opts.params opts.hints opts.model bits false 16 certPrec
        let okUnbD := semUnbD || legUnbD
        let ok := semUnbD || semBndD || legUnbD || legBndD
        IO.println s!"UNBOUNDED LWE-with-Hints Primal uSVP Certified Check ({opts.model.name}, perf={opts.hints.perfectHints}, mod={opts.hints.modularHints}:{opts.hints.modularHintMod}, approx={opts.hints.approxHints}, ineq={opts.hints.ineqHints}, sv={opts.hints.shortVecHints}, ∀ β ≥ 2{if okUnbD then ", ∀ d" else ""}, ≥ 2^{Interval.formatRat bits 2}):"
        if ok then
          IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitHintsUnboundedCertificate opts.params opts.hints opts.model bits 16 certPrec okUnbD
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status       : REJECTED"
          return 2
  | "certify-provable-dual" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-provable-dual requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let pNorm := opts.params.normalize certPrec
        if opts.classicDual then
          let maxBeta := opts.maxBeta.getD maxBetaGlobal
          let modSw : Bool := opts.smallSecretMod.isSome
          let ok := DualProvable.certifyProvableDualLowerBound opts.params opts.model bits maxBeta modSw opts.smallSecretMod certPrec
          IO.println s!"Classic Provable Dual Certified Check (2023/1508 + 2025/859, {opts.model.name}, modSwitch={modSw}, β ∈ [40, {maxBeta}], ≥ 2^{Interval.formatRat bits 2}):"
          if ok then
            IO.println "  Status       : CERTIFIED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitProvableDualCertificate opts.params opts.model bits maxBeta modSw opts.smallSecretMod certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
        if opts.generalDual then
          let rawHMin : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
          let hMinBits : Rat := if rawHMin ≤ 0 then 1 / 1000000 else rawHMin
          let mEff := if !opts.explicitModel && opts.model == .MATZOV then RedCostModel.BDGL16 else opts.model
          let maxB := opts.maxBeta.getD maxBetaGlobal
          let subsetCompleteOk := opts.unboundedCert &&
            DualProvable.certifyProvableDualGenFFTSubsetComplete opts.params mEff bits certPrec
          let completeOk := opts.unboundedCert &&
            (subsetCompleteOk || DualProvable.certifyProvableDualGenFFTComplete opts.params mEff bits hMinBits certPrec)
          let ok :=
            if opts.unboundedCert then
              completeOk || DualProvable.certifyProvableDualGenFFTLowerBoundTrulyUnbounded opts.params mEff bits hMinBits certPrec
            else
              DualProvable.certifyProvableDualGenFFTLowerBound opts.params mEff bits maxB hMinBits certPrec
          let gamma : Nat := if pNorm.q % 2 == 1 then 2 else 3
          let hdr :=
            if completeOk then "UNBOUNDED General-Dual Provable FFT Certified Check (2026/2186 Thm 2, ∀ β ≥ 2, ∀ m ≥ 1, ∀ n0+n1 ≤ n"
            else if opts.unboundedCert then "UNBOUNDED General-Dual Provable FFT Certified Check (2026/2186 Thm 2, ∀ β ≥ 2, ∀ m ≥ n"
            else s!"General-Dual Provable FFT Certified Check (2026/2186 Thm 2, β ∈ [40, {maxB}]"
          IO.println s!"{hdr}, {mEff.name}, γ={gamma}, H_min ≥ {Interval.formatRat hMinBits 3}b, ≥ 2^{Interval.formatRat bits 2}):"
          if ok then
            IO.println (if opts.unboundedCert then "  Status       : CERTIFIED UNBOUNDED (PASS)" else "  Status       : CERTIFIED (PASS)")
            match opts.emitCertPath with
            | some path =>
              let src :=
                if opts.unboundedCert then
                  Certificate.emitProvableDualGenFFTUnboundedCertificate opts.params mEff bits hMinBits certPrec
                else
                  Certificate.emitProvableDualGenFFTCertificate opts.params mEff bits maxB hMinBits certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
        let pMod := opts.smallSecretMod.getD 5
        let (kSize, _) := DualProvable.secretMarginalFloat pNorm.xs pNorm.n
        let effK := max 2 kSize
        if opts.unboundedCert then
          let rawHMin : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
          let hMinBits : Rat := if rawHMin ≤ 0 then 1 / 1000000 else rawHMin
          let univAllMOk := opts.smallSecretMod.isNone &&
            DualProvable.certifyProvableDualFFTUniversalAllM opts.params opts.model bits hMinBits certPrec
          let univOk := univAllMOk || (opts.smallSecretMod.isNone &&
            DualProvable.certifyProvableDualFFTUniversalUnbounded opts.params opts.model bits hMinBits certPrec)
          let ok := univOk ||
            DualProvable.certifyProvableDualFFTLowerBoundTrulyUnbounded opts.params opts.model bits pMod effK certPrec
          if univAllMOk then
            IO.println s!"UNBOUNDED Provable FFT Dual Certified Check (2026/2166 Thm 8, {opts.model.name}, ∀ pMod ≥ 2, ∀ nGuess+nFft ≤ n, ∀ β ≥ 2, ∀ m ≥ n + 1 [unbounded ∀ m, all 31 models], H_min ≥ {Interval.formatRat hMinBits 3}b, ≥ 2^{Interval.formatRat bits 2}):"
          else if univOk then
            IO.println s!"UNBOUNDED Provable FFT Dual Certified Check (2026/2166 Thm 8, {opts.model.name}, ∀ pMod ≥ 2, ∀ nGuess+nFft ≤ n, ∀ β ≥ 2, ∀ m ≥ n + 1, H_min ≥ {Interval.formatRat hMinBits 3}b, ≥ 2^{Interval.formatRat bits 2}):"
          else
            IO.println s!"UNBOUNDED Provable FFT Dual Certified Check (2026/2166 Thm 8, {opts.model.name}, p={pMod}, K={effK}, ∀ β ≥ 2, ∀ m ≥ n + 1, ≥ 2^{Interval.formatRat bits 2}):"
          if ok then
            IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src :=
                if univOk then
                  Certificate.emitProvableDualFFTUniversalUnboundedCertificate opts.params opts.model bits hMinBits certPrec
                else
                  Certificate.emitProvableDualFFTUnboundedCertificate opts.params opts.model bits pMod effK certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
        else
          let maxBeta := opts.maxBeta.getD maxBetaGlobal
          let okFft := DualProvable.certifyProvableDualFFTLowerBound opts.params opts.model bits maxBeta pMod effK certPrec
          let modSw : Bool := opts.smallSecretMod.isSome
          let okClassic := !okFft &&
            DualProvable.certifyProvableDualLowerBound opts.params opts.model bits maxBeta modSw opts.smallSecretMod certPrec
          if okFft then
            IO.println s!"Provable FFT Dual Certified Check (2026/2166 Thm 8, {opts.model.name}, p={pMod}, K={effK}, β ∈ [40, {maxBeta}], ≥ 2^{Interval.formatRat bits 2}):"
            IO.println "  Status       : CERTIFIED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitProvableDualFFTCertificate opts.params opts.model bits maxBeta pMod effK certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else if okClassic then
            IO.println s!"Classic Provable Dual Certified Check (2023/1508 + 2025/859 fallback, {opts.model.name}, modSwitch={modSw}, β ∈ [40, {maxBeta}], ≥ 2^{Interval.formatRat bits 2}):"
            IO.println "  Status       : CERTIFIED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitProvableDualCertificate opts.params opts.model bits maxBeta modSw opts.smallSecretMod certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println s!"Provable FFT Dual Certified Check (2026/2166 Thm 8, {opts.model.name}, p={pMod}, K={effK}, β ∈ [40, {maxBeta}], ≥ 2^{Interval.formatRat bits 2}):"
            IO.println "  Status       : REJECTED"
            return 2
  | "certify-provable-primal" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-provable-primal requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let mEff : RedCostModel := if opts.explicitModel then opts.model else .GDD26
        let okBB := checkBlockBinaryFreeHints opts.params mEff bits true (opts.quantum || mEff.isQuantum) maxBetaGlobal 120 certPrec
        let fastProv := decide (0 < mEff.linearSlopeLower) && mEff.progCGuard certPrec
        let okUnbD :=
          if fastProv then PrimalUSVP.certifyProvableProfileUnbounded opts.params mEff bits true 16 certPrec
          else PrimalUSVP.certifyProvableProfileAllModelsUnbounded opts.params mEff bits true 16 certPrec
        let ok := okBB && (okUnbD ||
          (if fastProv then PrimalUSVP.certifyProvableProfileUnbounded opts.params mEff bits false 16 certPrec
           else PrimalUSVP.certifyProvableProfileAllModelsUnbounded opts.params mEff bits false 16 certPrec))
        IO.println s!"GSA-Free Provable-Profile Unbounded Primal Certified Check (Li–Nguyen 2020/1237 Mordell RHF, {mEff.name}, ∀ β ≥ 2{if okUnbD then ", ∀ d" else ""}, ≥ 2^{Interval.formatRat bits 2}):"
        if !okBB then IO.println "  Free Hints   : FAIL (.blockBinary reduced instance below target)"
        if ok then
          IO.println "  Status       : CERTIFIED GSA-FREE UNBOUNDED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitProvableProfileUnboundedCertificate opts.params mEff bits 16 certPrec okUnbD
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status       : REJECTED"
          return 2
  | "certify-hybrid" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-hybrid requires --bits <target>"; return 1
      | some bits =>
        let certPrec : Nat := 16
        let pNorm := opts.params.normalize certPrec
        let qHyb : Bool := opts.quantum || opts.model.isQuantum
        let okBB := checkBlockBinaryFreeHints opts.params opts.model bits true qHyb maxBetaGlobal 120 certPrec
        let rawSplit : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
        let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
        let gScale : Rat := if opts.plainHybrid && !qHyb then 1 else 1 / 2
        let hybAmpScale : Rat := if qHyb then 1 / 2 else 1
        let useRot : Bool := pNorm.ringDegree > 1
        let ok16 := PrimalHybrid.certifyPrimalHybridCompleteUnbounded opts.params opts.model bits splitBits gScale useRot 16 16 16 certPrec hybAmpScale
        let stepUsed : Nat := if ok16 then 16 else 8
        let ok := okBB && (if ok16 then true else
          PrimalHybrid.certifyPrimalHybridCompleteUnbounded opts.params opts.model bits splitBits gScale useRot 8 8 8 certPrec hybAmpScale)
        let modeStr := if gScale == (1 : Rat) then "plain" else "MITM/Grover 1/2"
        let rotStr := if useRot then s!", N={pNorm.ringDegree} ring-rot" else ""
        IO.println s!"UNBOUNDED Primal Hybrid Certified Check ({opts.model.name}, ∀ ζ < {pNorm.n}, ∀ β ≥ 2, ∀ svpDim ≥ 2, ∀ d, {modeStr}, H_∞ ≥ {Interval.formatRat splitBits 3}b{rotStr}, incl. ζ={pNorm.n}, ≥ 2^{Interval.formatRat bits 2}):"
        if !okBB then IO.println "  Free Hints   : FAIL (.blockBinary reduced instance below target)"
        if ok then
          IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitPrimalHybridUnboundedCertificate opts.params opts.model bits splitBits gScale useRot stepUsed stepUsed stepUsed certPrec qHyb
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status       : REJECTED"
          return 2
  | "certify-all" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-all requires --bits <target>"; return 1
      | some bits =>
        let maxBeta := opts.maxBeta.getD maxBetaGlobal
        let maxSvp := opts.maxSvp.getD 120
        let certPrec : Nat := 16
        let pNorm := opts.params.normalize certPrec
        let rawSplitBits : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
        let splitBits : Rat := if rawSplitBits ≤ 0 then 1 / 1000000 else rawSplitBits
        if opts.unboundedCert then
          let qCert := opts.quantum || opts.model.isQuantum
          let effSplitBits : Rat := if qCert then splitBits / 2 else splitBits
          let hShanRaw : Rat := max splitBits (pNorm.xs.jointShannonLowerBits pNorm.n certPrec)
          let hShanBits : Rat := if qCert then hShanRaw / 2 else hShanRaw
          let masseyPen : Rat := if qCert then 1 else 3 / 2
          let hasLin := decide (0 < opts.model.linearSlopeLower)
          let fastUsvp := hasLin && opts.model.progCGuard certPrec
          let okBB := checkBlockBinaryFreeHints opts.params opts.model bits true qCert maxBeta maxSvp certPrec
          let okBddUnbD16 :=
            if hasLin then PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded opts.params opts.model bits true 16 16 certPrec
            else PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits true 16 16 certPrec
          let okBddUnbD8 := if okBddUnbD16 then true else
            if hasLin then PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded opts.params opts.model bits true 8 8 certPrec
            else PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits true 8 8 certPrec
          let bddUnbStep : Nat := if okBddUnbD16 then 16 else 8
          let okUUnbD :=
            if fastUsvp then PrimalUSVP.certifyLowerBoundTrulyUnbounded opts.params opts.model bits true bddUnbStep certPrec
            else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits true bddUnbStep certPrec
          let useUnbD : Bool := okUUnbD && okBddUnbD8
          let okBdd16 := if useUnbD then okBddUnbD16 else
            if hasLin then PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded opts.params opts.model bits false 16 16 certPrec
            else PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits false 16 16 certPrec
          let bddStep : Nat := if useUnbD then bddUnbStep else if okBdd16 then 16 else 8
          let okU := (if useUnbD then true else
            if fastUsvp then PrimalUSVP.certifyLowerBoundTrulyUnbounded opts.params opts.model bits false bddStep certPrec
            else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits false bddStep certPrec) && okBB
          let okBdd := (if useUnbD then true else if okBdd16 then true else
            if hasLin then PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded opts.params opts.model bits false 8 8 certPrec
            else PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits false 8 8 certPrec) && okBB
          let okD0 := Dual.certifyDualAllModelsTrulyUnbounded opts.params opts.model bits (99 / 100) bddStep certPrec
          let okDh0 := Dual.certifyDualHybridAllModelsTrulyUnbounded opts.params opts.model bits effSplitBits (99 / 100) 8 bddStep certPrec
          let poolExp : Rat := 2076 / 10000
          let useAmort := !(okD0 && okDh0)
          let okDAllRho := if !useAmort then okD0 else
            Dual.certifyDualAllRhoAllModelsTrulyUnbounded opts.params opts.model bits poolExp 1 (99 / 100) bddStep certPrec
          let okDhAllRho := if !useAmort then okDh0 else
            Dual.certifyDualHybridAllRhoAllModelsTrulyUnbounded opts.params opts.model bits effSplitBits hShanBits masseyPen poolExp 1 (99 / 100) 8 bddStep certPrec
          let allRhoOk := useAmort && okDAllRho && okDhAllRho
          let okD1 := if !useAmort then okD0 else if allRhoOk then true else
            Dual.certifyDualLowerBoundAmortizedTrulyUnbounded opts.params opts.model bits poolExp (99 / 100) bddStep certPrec 1
          let okDh1 := if !useAmort then okDh0 else if allRhoOk then true else
            Dual.certifyDualHybridLowerBoundAmortizedTrulyUnbounded opts.params opts.model bits effSplitBits hShanBits masseyPen poolExp (99 / 100) 8 bddStep certPrec 1
          let useRho := useAmort && !allRhoOk && !(okD1 && okDh1) && opts.model.sieveRhoLower > 1
          let rhoMinUsed : Rat := if useRho then opts.model.sieveRhoLower else 1
          let okD := if !useRho then okD1 else
            Dual.certifyDualLowerBoundAmortizedTrulyUnbounded opts.params opts.model bits poolExp (99 / 100) bddStep certPrec rhoMinUsed
          let okDh := if !useRho then okDh1 else
            Dual.certifyDualHybridLowerBoundAmortizedTrulyUnbounded opts.params opts.model bits effSplitBits hShanBits masseyPen poolExp (99 / 100) 8 bddStep certPrec rhoMinUsed
          let rawFolded : Rat := pNorm.xs.foldedModMinEntropyBits pNorm.n certPrec
          let rawFoldedGe3 : Rat := pNorm.xs.foldedModGe3MinEntropyBits pNorm.n certPrec
          let foldedBits : Rat := if rawFolded ≤ 0 then 1 / 1000000 else rawFolded
          let foldedGe3Bits : Rat := if rawFoldedGe3 ≤ 0 then 1 / 1000000 else rawFoldedGe3
          let effFoldedBits : Rat := if qCert then foldedBits / 2 else foldedBits
          let mslscQuantCap : Rat := if qCert then 1 / 2 else 1
          let mslscQuantMin : Rat := min effFoldedBits mslscQuantCap
          let mslscHScale : Rat := if qCert then 1 / 2 else 1
          let mslscRho : Rat := if opts.model.sieveRhoLower > 1 then opts.model.sieveRhoLower else 1
          let mslscCoupled := opts.withMSLSC &&
            Dual.certifyDualMSLSCRotCoupledAllRhoAllModelsTrulyUnbounded opts.params opts.model bits
              foldedBits foldedGe3Bits mslscHScale poolExp 1 (99 / 100) 8 bddStep certPrec
          let mslscAllRho := opts.withMSLSC && !mslscCoupled &&
            Dual.certifyDualMSLSCRotAllRhoAllModelsTrulyUnbounded opts.params opts.model bits mslscQuantMin poolExp 1 (99 / 100) 8 bddStep certPrec
          let okMslsc :=
            if !opts.withMSLSC then true
            else mslscCoupled || mslscAllRho || Dual.certifyDualMSLSCRotTrulyUnbounded opts.params opts.model bits mslscQuantMin poolExp (99 / 100) 8 bddStep certPrec mslscRho
          let hybAmpScale : Rat := if qCert then 1 / 2 else 1
          let okPhyb :=
            if !opts.withPrimalHybrid then true
            else PrimalHybrid.certifyPrimalHybridCompleteUnbounded opts.params opts.model bits splitBits (1 / 2) true 16 bddStep bddStep certPrec hybAmpScale
          let okProbBabai := opts.withPrimalHybrid &&
            PrimalHybrid.certifyProbBabaiHybridUnbounded opts.params opts.model bits splitBits (1 / 2) hybAmpScale true 16 bddStep certPrec
          let okBkwVar := !qCert && CodedBKW.certifyVariableWidthBKWLowerBound opts.params bits splitBits (99 / 100) certPrec
          let okBkwQVar := qCert && CodedBKW.certifyQuantumVariableWidthBKWLowerBound opts.params bits splitBits (99 / 100) certPrec
          let okBkwKf15 := CodedBKW.certifyKF15ProgBKWLowerBound opts.params bits splitBits qCert (99 / 100) certPrec
          let okBkw :=
            if qCert then okBkwQVar || CodedBKW.certifyQuantumLowerBound opts.params bits splitBits (99 / 100) certPrec
            else okBkwVar || CodedBKW.certifyLowerBound opts.params bits splitBits (99 / 100) certPrec
          let gbActive := (AroraGB.boundedEquationsAt pNorm pNorm.n certPrec).isSome
          let gbOmega : Rat := if qCert then 1 else 2
          let gbBlockBinOk : Bool := match pNorm.xs with
            | .blockBinary numBlocks blockLen =>
              if 0 < numBlocks && 2 ≤ blockLen && AroraGB.isDiscreteGaussian pNorm.xe &&
                 0 ≤ (pNorm.xe.varianceInterval (pNorm.m.getD pNorm.n) certPrec).lo then
                let hBlk := ((Interval.ofNat blockLen).log2 certPrec).lo
                0 < hBlk && AroraGB.certifyBlockBinaryTailCutGBLowerBound opts.params numBlocks blockLen
                  bits hBlk (if qCert then 1 / 2 else 1) gbOmega (if qCert then 1 / 2 else 1) certPrec
              else false
            | _ => false
          let okGbFull := gbActive && AroraGB.certifySteinerHybridGBFullLowerBound opts.params bits effSplitBits 1 gbOmega none certPrec
          let okGbMac := gbActive && AroraGB.certifyAssumptionFreeAlgebraicLowerBound opts.params bits effSplitBits 1 gbOmega certPrec
          let okGbTail := !gbActive &&
            0 ≤ (pNorm.xe.varianceInterval (pNorm.m.getD pNorm.n) certPrec).lo &&
            AroraGB.certifyTailCutGaussianAlgebraicLowerBound opts.params bits effSplitBits 1 gbOmega (if qCert then 1 / 2 else 1) certPrec
          let okGbFinTail := !gbActive && !okGbTail &&
            0 ≤ (pNorm.xe.varianceInterval (pNorm.m.getD pNorm.n) certPrec).lo &&
            AroraGB.certifyFiniteSampleTailCutGBLowerBound opts.params bits effSplitBits 1 gbOmega (if qCert then 1 / 2 else 1) none certPrec
          let okGb := (if gbActive then (okGbFull || AroraGB.certifySteinerHybridGBLowerBound opts.params bits effSplitBits 1 gbOmega none certPrec) else (okGbTail || okGbFinTail)) || gbBlockBinOk
          let suppActive := (Guess.exactSupportLog2 pNorm.xs pNorm.n certPrec).isSome
          let okSupp :=
            if suppActive then
              if qCert then
                Guess.certifySupportLowerBound opts.params bits true certPrec &&
                Guess.certifyQuantumMITMAndRep0LowerBound opts.params bits certPrec
              else
                Guess.certifySupportLowerBound opts.params bits false certPrec &&
                Guess.certifyMITMAndRep0LowerBound opts.params bits certPrec
            else
              Guess.certifyAnySecretGuessLowerBound opts.params bits splitBits qCert certPrec
          let tsPrec : Nat := 24
          let effUseD4f := opts.useD4f || TwoStep.modelUsesD4f opts.model
          let (tsInfo, tsUnbM, tsAllBeta1) : (Option (Nat × Nat × Nat × Bool × Rat) × Bool × Bool) :=
            if !opts.withTwoStep || !okBB then (none, false, false)
            else
              let lbRes := TwoStep.estimateTwoStepLowerBound opts.params effUseD4f opts.model tsPrec
              match TwoStep.buildTwoStepAllBeta1Witness opts.params bits effUseD4f opts.model tsPrec with
              | some (mCut, segs3, tailDs) =>
                if TwoStep.certifyTwoStepAllBeta1 opts.params mCut segs3 tailDs bits effUseD4f opts.model tsPrec then
                  (some (lbRes.mOpt, tailDs - 1, tailDs, effUseD4f, lbRes.ropLog2.lo), true, true)
                else (none, false, false)
              | none =>
                match TwoStep.buildTwoStepUnboundedWitness opts.params bits effUseD4f opts.model tsPrec with
                | some (mCut, segs, tailB, tailDs) =>
                  if TwoStep.certifyTwoStepTrulyUnbounded opts.params mCut segs tailB tailDs bits effUseD4f opts.model tsPrec then
                    (some (lbRes.mOpt, tailB, tailDs, effUseD4f, lbRes.ropLog2.lo), true, false)
                  else
                    let tsCands : List (Nat × Nat) :=
                      if !lbRes.found then []
                      else
                        [ (lbRes.betaOpt, lbRes.dSvp), (lbRes.betaOpt, lbRes.dSvp - 1)
                        , (lbRes.betaOpt + 1, lbRes.dSvp - 1), (lbRes.betaOpt + 1, lbRes.dSvp - 2)
                        , (lbRes.betaOpt + 2, lbRes.dSvp - 2), (lbRes.betaOpt + 2, lbRes.dSvp - 3)
                        , (lbRes.betaOpt + 3, lbRes.dSvp - 3), (lbRes.betaOpt + 4, lbRes.dSvp - 4) ]
                    match tsCands.find? fun (b, ds) =>
                        TwoStep.certifyTwoStepLowerBound opts.params lbRes.mOpt b ds bits effUseD4f opts.model tsPrec with
                    | some (wB, wDs) => (some (lbRes.mOpt, wB, wDs, effUseD4f, lbRes.ropLog2.lo), false, false)
                    | none => (none, false, false)
                | none =>
                  let tsCands : List (Nat × Nat) :=
                    if !lbRes.found then []
                    else
                      [ (lbRes.betaOpt, lbRes.dSvp), (lbRes.betaOpt, lbRes.dSvp - 1)
                      , (lbRes.betaOpt + 1, lbRes.dSvp - 1), (lbRes.betaOpt + 1, lbRes.dSvp - 2)
                      , (lbRes.betaOpt + 2, lbRes.dSvp - 2), (lbRes.betaOpt + 2, lbRes.dSvp - 3)
                      , (lbRes.betaOpt + 3, lbRes.dSvp - 3), (lbRes.betaOpt + 4, lbRes.dSvp - 4) ]
                  match tsCands.find? fun (b, ds) =>
                      TwoStep.certifyTwoStepLowerBound opts.params lbRes.mOpt b ds bits effUseD4f opts.model tsPrec with
                  | some (wB, wDs) => (some (lbRes.mOpt, wB, wDs, effUseD4f, lbRes.ropLog2.lo), false, false)
                  | none => (none, false, false)
          let okPrimal := if opts.withTwoStep then tsInfo.isSome else okU
          let qTag := if qCert then "QUANTUM UNBOUNDED" else "UNBOUNDED"
          let entLabel := if qCert then s!"Grover H_∞/2 ≥ {Interval.formatRat effSplitBits 3}b" else s!"H_∞ ≥ {Interval.formatRat splitBits 3}b"
          let dTag := if useUnbD then ", ∀ d" else ""
          IO.println s!"{qTag} Full-Suite Certified Check ({opts.model.name}, ∀ β ≥ 2, ∀ svpDim ≥ 2{dTag}, ∀ m ≥ 1, {entLabel}, ≥ 2^{Interval.formatRat bits 2}):"
          if opts.withTwoStep then
            IO.println s!"  Two-Step LB  : {if tsInfo.isSome then (if tsAllBeta1 then "PASS (unbounded ∀ m ≥ 1, ∀ beta1 ≥ 2, ∀ bp ≥ 2)" else if tsUnbM then "PASS (unbounded ∀ m ≥ 1, ∀ bp ≥ 2)" else "PASS (Alg. 4 ∀ bp ∈ [β_stop+1, d_svp])") else "FAIL"}"
          IO.println s!"  Primal uSVP  : {if okU then (if useUnbD then "PASS (unbounded ∀ β ≥ 2, ∀ d)" else "PASS (unbounded ∀ β ≥ 2)") else if opts.withTwoStep && tsInfo.isSome then "SKIP (upgraded by Two-Step LB)" else "FAIL"}"
          IO.println s!"  Primal BDD   : {if okBdd then (if useUnbD then "PASS (unbounded ∀ β ≥ 2, svpDim ≥ 2, ∀ d)" else "PASS (unbounded ∀ β ≥ 2, svpDim ≥ 2)") else "FAIL"}"
          if opts.withPrimalHybrid then
            let babaiNote := if okProbBabai then " [+ ζ≤n & prob-Babai]" else " [+ ζ≤n]"
            IO.println s!"  Primal Hyb   : {if okPhyb then s!"PASS (unbounded ∀ ζ < {pNorm.n}, ∀ β ≥ 2, svpDim ≥ 2, ∀ d, MITM/Grover + N={max 1 pNorm.ringDegree} rot){babaiNote}" else "FAIL"}"
          let rhoNote :=
            if allRhoOk then
              if opts.model.sieveRhoLower > 1 then
                s!", ∀ ρ ≥ 1 radius-coupled pool (incl. ρ≥{Interval.formatRat opts.model.sieveRhoLower 4}≤√(4/3))"
              else ", ∀ ρ ≥ 1 radius-coupled pool"
            else if useRho then s!", ρ≥{Interval.formatRat rhoMinUsed 4}≤√(4/3)"
            else ""
          IO.println s!"  Classic Dual : {if okD then (if useAmort then s!"PASS (unbounded ∀ β ≥ 2, m ≥ 1, 2-sieve pool-amortized{rhoNote})" else "PASS (unbounded ∀ β ≥ 2, m ≥ 1)") else "FAIL"}"
          let dhEntNote := if qCert then s!"Grover Massey H/2-1 ≥ {Interval.formatRat hShanBits 3}b-1" else s!"Massey H ≥ {Interval.formatRat hShanBits 3}b"
          IO.println s!"  Dual Hybrid  : {if okDh then (if useAmort then s!"PASS (unbounded ∀ kLat ≤ n, β ≥ 2, m ≥ 1, {dhEntNote} + pool-amortized{rhoNote})" else "PASS (unbounded ∀ kLat ≤ n, β ≥ 2, m ≥ 1)") else "FAIL"}"
          if opts.withMSLSC then
            let mslscModeStr :=
              if mslscCoupled then s!", ∀ ρ ≥ 1, ∀ pMod ≥ 2 coupled (p=2 rounding noise + p≥3 H_∞ ≥ {Interval.formatRat (min foldedGe3Bits (1584 / 1000)) 3}b)"
              else if mslscAllRho then s!", ∀ ρ ≥ 1, folded H_∞(mod p) ≥ {Interval.formatRat mslscQuantMin 2}b"
              else s!", folded H_∞(mod p) ≥ {Interval.formatRat mslscQuantMin 2}b"
            IO.println s!"  MS-LSC + Rot : {if okMslsc then s!"PASS (unbounded ∀ kLat ≤ n, β ≥ 2, m ≥ 1{mslscModeStr}, N={max 1 pNorm.ringDegree} rot)" else "FAIL"}"
          let bkwPassStr :=
            if qCert then
              let qvTag := if okBkwQVar then "∀ steps : List ℕ (incl. t=0 & var-width)" else "∀ b ≥ 1, t ≥ 1"
              let kfTag := if okBkwKf15 then " [+ KF15 ∀ (b_i,p_i)]" else ""
              s!"PASS (unbounded quantum √BKW {qvTag}{kfTag})"
            else if okBkwVar then
              s!"PASS (unbounded ∀ steps : List ℕ, incl. t=0 & var-width){if okBkwKf15 then " [+ KF15 ∀ (b_i,p_i)]" else ""}"
            else "PASS (unbounded ∀ b ≥ 1, t ≥ 1)"
          IO.println s!"  Unbounded BKW: {if okBkw then bkwPassStr else "FAIL"}"
          let gbExpTag := match AroraGB.secretMaxVarExp pNorm.xs with
            | some 1 => ", square-free x_i²=x_i"
            | some e => s!", field-eq deg ≤ {e}"
            | none => ""
          let gbQuantTag := if okGbFull then "∀ kGuess ≤ n" else "∀ kGuess < n"
          let gbMacTag := if okGbMac then " + Macaulay assumption-free" else ""
          let gbBbTag := if gbBlockBinOk then " + exact block-simplex quotient" else ""
          IO.println s!"  Arora-GB     : {if !gbActive then (if okGbTail then s!"PASS (tail-cut Gaussian ∀ kGuess ≤ n, ∀ B ≥ 0, assumption-free{gbBbTag})" else if okGbFinTail then s!"PASS (finite-sample tail-cut Gaussian ∀ kGuess ≤ n, ∀ B ≥ 0{gbBbTag})" else if gbBlockBinOk then "PASS (block-binary exact simplex quotient ∀ kGuess ≤ k, ∀ B ≥ 0)" else "FAIL") else if okGb then (if qCert then s!"PASS (Steiner {gbQuantTag}, quantum ω=1{gbExpTag}{gbMacTag}{gbBbTag})" else s!"PASS (Steiner {gbQuantTag}{gbExpTag}{gbMacTag}{gbBbTag})") else "FAIL"}"
          IO.println s!"  Secret Supp  : {if !suppActive then (if okSupp then "PASS (min-entropy secret search)" else "FAIL") else if okSupp then (if qCert then "PASS (Grover √|S| exact support + quantum May21 Rep-0)" else "PASS (exact support cardinality + MITM √|S| & May21 Rep-0)") else "FAIL"}"
          if okBB && okPrimal && okBdd && okPhyb && okD && okDh && okMslsc && okBkw && okGb && okSupp then
            match tsInfo with
            | some (mW, bW, dsW, _, lbLo) =>
              IO.println s!"  Witness      : m={mW}, β_stop={bW}, d_svp={dsW}, Two-Step LB ≈ 2^{Interval.formatRat lbLo 2}"
            | none => pure ()
            IO.println (if qCert then "  Status       : CERTIFIED QUANTUM UNBOUNDED (PASS)" else "  Status       : CERTIFIED UNBOUNDED (PASS)")
            match opts.emitCertPath with
            | some path =>
              let tsArg := tsInfo.map fun (mW, bW, dsW, d4fW, _) => (mW, bW, dsW, d4fW)
              let amortArg : Option (Rat × Rat × Rat × Rat) := if useAmort then some (hShanBits, masseyPen, poolExp, rhoMinUsed) else none
              let src := Certificate.emitAllUnboundedCertificate opts.params opts.model bits tsArg okU effSplitBits (99 / 100) 8 bddStep bddStep certPrec tsPrec gbActive suppActive amortArg qCert opts.withMSLSC useUnbD opts.withPrimalHybrid
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
        let okBB := checkBlockBinaryFreeHints opts.params opts.model bits false false maxBeta maxSvp certPrec
        let okU := PrimalUSVP.certifyLowerBound opts.params opts.model bits maxBeta certPrec && okBB
        let okBdd := PrimalHybrid.certifyBDDLowerBound opts.params opts.model bits maxBeta maxSvp certPrec && okBB
        let okD := Dual.certifyDualLowerBound opts.params opts.model bits maxBeta (99 / 100) certPrec && okBB
        let okDh := Dual.certifyDualHybridLowerBound opts.params opts.model bits maxBeta splitBits (99 / 100) certPrec && okBB
        let okBkw := CodedBKW.certifyLowerBound opts.params bits splitBits (99 / 100) certPrec && okBB
        if opts.withTwoStep then
          let tsPrec : Nat := 24
          let effUseD4f := opts.useD4f || TwoStep.modelUsesD4f opts.model
          let lbRes := TwoStep.estimateTwoStepLowerBound opts.params effUseD4f opts.model tsPrec
          let tsCands : List (Nat × Nat) :=
            if !lbRes.found || !okBB then []
            else
              [ (lbRes.betaOpt, lbRes.dSvp), (lbRes.betaOpt, lbRes.dSvp - 1)
              , (lbRes.betaOpt + 1, lbRes.dSvp - 1), (lbRes.betaOpt + 1, lbRes.dSvp - 2)
              , (lbRes.betaOpt + 2, lbRes.dSvp - 2), (lbRes.betaOpt + 2, lbRes.dSvp - 3)
              , (lbRes.betaOpt + 3, lbRes.dSvp - 3), (lbRes.betaOpt + 4, lbRes.dSvp - 4) ]
          let tsHit := tsCands.find? fun (b, ds) =>
            TwoStep.certifyTwoStepLowerBound opts.params lbRes.mOpt b ds bits effUseD4f opts.model tsPrec
          let okTs := tsHit.isSome
          IO.println s!"Unified Full-Suite + Two-Step Certified Check ({opts.model.name}, β ∈ [40, {maxBeta}], svpDim ∈ [2, {maxSvp}], H_∞ ≥ {Interval.formatRat splitBits 3}b, d4f={effUseD4f}, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Two-Step LB  : {if okTs then "PASS" else "FAIL"}"
          IO.println s!"  Primal uSVP  : {if okU then "PASS" else "SKIP (upgraded by Two-Step LB)"}"
          IO.println s!"  Primal BDD   : {if okBdd then "PASS" else "FAIL"}"
          IO.println s!"  Classic Dual : {if okD then "PASS" else "FAIL"}"
          IO.println s!"  Dual Hybrid  : {if okDh then "PASS" else "FAIL"}"
          IO.println s!"  Unbounded BKW: {if okBkw then "PASS" else "FAIL"}"
          match tsHit with
          | some (wB, wDs) =>
            if okBdd && okD && okDh && okBkw then
              IO.println s!"  Witness      : m={lbRes.mOpt}, β_stop={wB}, d_svp={wDs}, Two-Step LB ≈ 2^{Interval.formatRat lbRes.ropLog2.lo 2}"
              IO.println "  Status       : CERTIFIED (PASS)"
              match opts.emitCertPath with
              | some path =>
                let src := Certificate.emitAllWithTwoStepCertificate opts.params opts.model bits
                  lbRes.mOpt wB wDs effUseD4f okU maxBeta maxSvp splitBits (99 / 100) certPrec tsPrec
                IO.FS.writeFile path src
                IO.println s!"  Certificate  : wrote {path}"
              | none => pure ()
              return 0
            else
              IO.println "  Status       : REJECTED"
              return 2
          | none =>
            IO.println "  Status       : REJECTED"
            return 2
        else
          IO.println s!"Full-Suite Certified Check ({opts.model.name}, β ∈ [40, {maxBeta}], svpDim ∈ [2, {maxSvp}], H_∞ ≥ {Interval.formatRat splitBits 3}b, ≥ 2^{Interval.formatRat bits 2}):"
          IO.println s!"  Primal uSVP  : {if okU then "PASS" else "FAIL"}"
          IO.println s!"  Primal BDD   : {if okBdd then "PASS" else "FAIL"}"
          IO.println s!"  Classic Dual : {if okD then "PASS" else "FAIL"}"
          IO.println s!"  Dual Hybrid  : {if okDh then "PASS" else "FAIL"}"
          IO.println s!"  Unbounded BKW: {if okBkw then "PASS" else "FAIL"}"
          if okU && okBdd && okD && okDh && okBkw then
            IO.println "  Status       : CERTIFIED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitAllCertificate opts.params opts.model bits maxBeta maxSvp splitBits (99 / 100) certPrec
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED"
            return 2
  | "certify-lwr" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-lwr requires --bits <target>"; return 1
      | some targetLwrBits =>
        match parseLWRMode opts with
        | .error e => IO.eprintln s!"Error: {e}"; return 1
        | .ok mode =>
          let effPrec : Nat := if opts.unboundedCert || opts.renyiLwr then 16 else defaultPrec
          let red := LWR.reduceLWR opts.lwrParams mode effPrec
          if !red.valid then
            IO.eprintln s!"Reduction invalid: {red.theoremName}"
            return 2
          let qLwr : Bool := opts.quantum || opts.model.isQuantum
          let checkSourceDual (srcP : LWEParams) (reqB spB rawSp : Rat) (cPrec : Nat) : (Bool × Bool) :=
            let effSpB : Rat := if qLwr then spB / 2 else spB
            let d0 := Dual.certifyDualAllModelsTrulyUnbounded srcP opts.model reqB (99 / 100) 16 cPrec
            let dh0 := Dual.certifyDualHybridAllModelsTrulyUnbounded srcP opts.model reqB effSpB (99 / 100) 8 16 cPrec
            let pS := srcP.normalize cPrec
            let rawSh : Rat := max rawSp (pS.xs.jointShannonLowerBits pS.n cPrec)
            let hShBase : Rat := if rawSh ≤ 0 then 1 / 1000000 else rawSh
            let hSh : Rat := if qLwr then hShBase / 2 else hShBase
            let mPen : Rat := if qLwr then 1 else 3 / 2
            let pExp : Rat := 2076 / 10000
            let rhoM : Rat := if opts.model.sieveRhoLower > 1 then opts.model.sieveRhoLower else 1
            let okD := d0 ||
              Dual.certifyDualAllRhoAllModelsTrulyUnbounded srcP opts.model reqB pExp 1 (99 / 100) 16 cPrec ||
              Dual.certifyDualLowerBoundAmortizedTrulyUnbounded srcP opts.model reqB pExp (99 / 100) 16 cPrec rhoM
            let okDh := dh0 ||
              Dual.certifyDualHybridAllRhoAllModelsTrulyUnbounded srcP opts.model reqB effSpB hSh mPen pExp 1 (99 / 100) 8 16 cPrec ||
              Dual.certifyDualHybridLowerBoundAmortizedTrulyUnbounded srcP opts.model reqB effSpB hSh mPen pExp (99 / 100) 8 16 cPrec rhoM
            (okD, okDh)
          if opts.renyiLwr then
            let certPrec : Nat := 16
            let orderA : Rat := 256
            let renyiPen : Rat := match red.statFloorBits with
              | none => 0
              | some sf => (RedCostModel.log2Add (Interval.point 0) (Interval.neg sf) certPrec).hi
            let reqScaled : Rat := targetLwrBits * (orderA / (orderA - 1)) + renyiPen + red.multLossLog2.hi + (1 / 100)
            let reqLweBits : Rat := if red.epsExponent > 0 then reqScaled / red.epsExponent else reqScaled
            let transBits := LWR.translateSecurityBitsRenyi red (Interval.point reqLweBits) orderA certPrec
            let sdBits := LWR.translateSecurityBits red (Interval.point reqLweBits) certPrec
            let renyiOk := transBits.lo ≥ targetLwrBits
            let pSrc := red.sourceLWE.normalize certPrec
            let rawSplit : Rat := pSrc.xs.jointMinEntropyBits pSrc.n certPrec
            let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
            let hasLin := decide (0 < opts.model.linearSlopeLower)
            let fastUsvp := hasLin && opts.model.progCGuard certPrec
            let okU :=
              if fastUsvp then
                PrimalUSVP.certifyLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 certPrec ||
                PrimalUSVP.certifyLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 certPrec
              else
                PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 certPrec ||
                PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 certPrec
            let okBdd :=
              if hasLin then
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 16 certPrec
              else
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 16 certPrec
            let (okD, okDh) := checkSourceDual red.sourceLWE reqLweBits splitBits rawSplit certPrec
            let okB :=
              if qLwr then
                CodedBKW.certifyQuantumVariableWidthBKWLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec ||
                CodedBKW.certifyQuantumLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec
              else CodedBKW.certifyLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec
            IO.println s!"{if qLwr then "QUANTUM UNBOUNDED" else "UNBOUNDED"} Rényi-Tightened LWR Certified Check ({opts.model.name}, a={Interval.formatRat orderA 0}, ∀ β ≥ 2, ∀ d, search-game tailcut):"
            IO.println s!"  Reduction      : {red.theoremName}"
            IO.println s!"  Target LWR     : ≥ 2^{Interval.formatRat targetLwrBits 2}"
            IO.println s!"  Req Source LWE : ≥ 2^{Interval.formatRat reqLweBits 2} (Rényi LWR ≥ 2^{Interval.formatRat transBits.lo 2} vs SD cap 2^{Interval.formatRat sdBits.lo 2})"
            IO.println s!"  Rényi Transfer : {if renyiOk then "PASS" else "FAIL"}"
            IO.println s!"  Source uSVP    : {if okU then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source BDD     : {if okBdd then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source Dual    : {if okD then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source DualHyb : {if okDh then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source BKW     : {if okB then (if qLwr then "PASS (unbounded quantum √BKW)" else "PASS (unbounded)") else "FAIL"}"
            if renyiOk && okU && okBdd && okD && okDh && okB then
              IO.println (if qLwr then "  Status         : CERTIFIED QUANTUM RENYI UNBOUNDED (PASS)" else "  Status         : CERTIFIED RENYI UNBOUNDED (PASS)")
              match opts.emitCertPath with
              | some path =>
                let src := Certificate.emitLWRRenyiUnboundedCertificate opts.lwrParams mode opts.model reqLweBits orderA certPrec none 24 qLwr
                IO.FS.writeFile path src
                IO.println s!"  Certificate    : wrote {path}"
              | none => pure ()
              return 0
            else
              IO.println "  Status         : REJECTED"
              return 2
          -- Compute tight required source LWE bits using exact `log2Add` statistical margin
          let statMargin : Rat := match red.statFloorBits with
            | none => 0
            | some sf =>
              if sf.lo ≥ targetLwrBits + 10 then 1 / 100
              else if sf.lo ≥ targetLwrBits + 4 then 1 / 10
              else 1
          let reqLweBits : Rat :=
            let base := targetLwrBits + red.multLossLog2.hi + statMargin
            if red.epsExponent > 0 then base / red.epsExponent else base
          let transBits := LWR.translateSecurityBits red (Interval.point reqLweBits) effPrec
          let statOk := transBits.lo ≥ targetLwrBits
          if opts.unboundedCert then
            let certPrec : Nat := 16
            let pSrc := red.sourceLWE.normalize certPrec
            let rawSplit : Rat := pSrc.xs.jointMinEntropyBits pSrc.n certPrec
            let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
            let hasLin := decide (0 < opts.model.linearSlopeLower)
            let fastUsvp := hasLin && opts.model.progCGuard certPrec
            let okUUnb :=
              if fastUsvp then PrimalUSVP.certifyLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 certPrec
              else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 certPrec
            let okU := okUUnb ||
              (if fastUsvp then PrimalUSVP.certifyLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 certPrec
               else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 certPrec)
            let okBdd :=
              if hasLin then
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 16 certPrec
              else
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded red.sourceLWE opts.model reqLweBits false 16 16 certPrec
            let (okD, okDh) := checkSourceDual red.sourceLWE reqLweBits splitBits rawSplit certPrec
            let okB :=
              if qLwr then
                CodedBKW.certifyQuantumVariableWidthBKWLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec ||
                CodedBKW.certifyQuantumLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec
              else CodedBKW.certifyLowerBound red.sourceLWE reqLweBits splitBits (99 / 100) certPrec
            let tsPrec : Nat := 24
            let effUseD4f := opts.useD4f || TwoStep.modelUsesD4f opts.model
            let (tsInfo, tsUnbM, tsAllBeta1) : (Option (Nat × Nat × Nat × Bool × Rat) × Bool × Bool) :=
              if !opts.withTwoStep then (none, false, false)
              else
                let lbRes := TwoStep.estimateTwoStepLowerBound red.sourceLWE effUseD4f opts.model tsPrec
                match TwoStep.buildTwoStepAllBeta1Witness red.sourceLWE reqLweBits effUseD4f opts.model tsPrec with
                | some (mCut, segs3, tailDs) =>
                  if TwoStep.certifyTwoStepAllBeta1 red.sourceLWE mCut segs3 tailDs reqLweBits effUseD4f opts.model tsPrec then
                    (some (lbRes.mOpt, tailDs - 1, tailDs, effUseD4f, lbRes.ropLog2.lo), true, true)
                  else (none, false, false)
                | none =>
                  match TwoStep.buildTwoStepUnboundedWitness red.sourceLWE reqLweBits effUseD4f opts.model tsPrec with
                  | some (mCut, segs, tailB, tailDs) =>
                    if TwoStep.certifyTwoStepTrulyUnbounded red.sourceLWE mCut segs tailB tailDs reqLweBits effUseD4f opts.model tsPrec then
                      (some (lbRes.mOpt, tailB, tailDs, effUseD4f, lbRes.ropLog2.lo), true, false)
                    else
                      let tsCands : List (Nat × Nat) :=
                        if !lbRes.found then []
                        else
                          [ (lbRes.betaOpt, lbRes.dSvp), (lbRes.betaOpt, lbRes.dSvp - 1)
                          , (lbRes.betaOpt + 1, lbRes.dSvp - 1), (lbRes.betaOpt + 1, lbRes.dSvp - 2)
                          , (lbRes.betaOpt + 2, lbRes.dSvp - 2), (lbRes.betaOpt + 2, lbRes.dSvp - 3) ]
                      match tsCands.find? fun (b, ds) =>
                          TwoStep.certifyTwoStepLowerBound red.sourceLWE lbRes.mOpt b ds reqLweBits effUseD4f opts.model tsPrec with
                      | some (wB, wDs) => (some (lbRes.mOpt, wB, wDs, effUseD4f, lbRes.ropLog2.lo), false, false)
                      | none => (none, false, false)
                  | none =>
                    let tsCands : List (Nat × Nat) :=
                      if !lbRes.found then []
                      else
                        [ (lbRes.betaOpt, lbRes.dSvp), (lbRes.betaOpt, lbRes.dSvp - 1)
                        , (lbRes.betaOpt + 1, lbRes.dSvp - 1), (lbRes.betaOpt + 1, lbRes.dSvp - 2)
                        , (lbRes.betaOpt + 2, lbRes.dSvp - 2), (lbRes.betaOpt + 2, lbRes.dSvp - 3) ]
                    match tsCands.find? fun (b, ds) =>
                        TwoStep.certifyTwoStepLowerBound red.sourceLWE lbRes.mOpt b ds reqLweBits effUseD4f opts.model tsPrec with
                    | some (wB, wDs) => (some (lbRes.mOpt, wB, wDs, effUseD4f, lbRes.ropLog2.lo), false, false)
                    | none => (none, false, false)
            let okPrimal := if opts.withTwoStep then tsInfo.isSome else okU
            IO.println s!"{if qLwr then "QUANTUM UNBOUNDED" else "UNBOUNDED"} End-to-End LWR Certified Check ({opts.model.name}, ∀ β ≥ 2, ∀ svpDim ≥ 2, ∀ d, ∀ m ≥ 1):"
            IO.println s!"  Reduction      : {red.theoremName}"
            IO.println s!"  Target LWR     : ≥ 2^{Interval.formatRat targetLwrBits 2}"
            IO.println s!"  Req Source LWE : ≥ 2^{Interval.formatRat reqLweBits 2} (translated LWR ≥ 2^{Interval.formatRat transBits.lo 2})"
            IO.println s!"  Stat Floor OK  : {if statOk then "PASS" else "FAIL"}"
            if opts.withTwoStep then
              IO.println s!"  Source Two-Step: {if tsInfo.isSome then (if tsAllBeta1 then "PASS (unbounded ∀ m ≥ 1, ∀ beta1 ≥ 2, ∀ bp ≥ 2)" else if tsUnbM then "PASS (unbounded ∀ m ≥ 1, ∀ bp ≥ 2)" else "PASS (Alg. 4)") else "FAIL"}"
            IO.println s!"  Source uSVP    : {if okU then (if okUUnb then "PASS (unbounded ∀ β ≥ 2, ∀ d)" else "PASS (unbounded ∀ β ≥ 2)") else if opts.withTwoStep && tsInfo.isSome then "SKIP (upgraded by Two-Step LB)" else "FAIL"}"
            IO.println s!"  Source BDD     : {if okBdd then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source Dual    : {if okD then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source DualHyb : {if okDh then "PASS (unbounded)" else "FAIL"}"
            IO.println s!"  Source BKW     : {if okB then (if qLwr then "PASS (unbounded quantum √BKW)" else "PASS (unbounded)") else "FAIL"}"
            if statOk && okPrimal && okBdd && okD && okDh && okB then
              IO.println (if qLwr then "  Status         : CERTIFIED QUANTUM UNBOUNDED (PASS)" else "  Status         : CERTIFIED UNBOUNDED (PASS)")
              match opts.emitCertPath with
              | some path =>
                let tsArg := tsInfo.map fun (mW, bW, dsW, d4fW, _) => (mW, bW, dsW, d4fW)
                let src := Certificate.emitLWRUnboundedCertificate opts.lwrParams mode opts.model reqLweBits tsArg certPrec tsPrec (some targetLwrBits) qLwr
                IO.FS.writeFile path src
                IO.println s!"  Certificate    : wrote {path}"
              | none => pure ()
              return 0
            else
              IO.println "  Status         : REJECTED"
              return 2
          let maxBeta := opts.maxBeta.getD maxBetaGlobal
          let pSrcB := red.sourceLWE.normalize defaultPrec
          let rawSplitB : Rat := pSrcB.xs.jointMinEntropyBits pSrcB.n defaultPrec
          let splitBitsB : Rat := if rawSplitB ≤ 0 then 1 / 1000000 else rawSplitB
          let okU := PrimalUSVP.certifyLowerBound red.sourceLWE opts.model reqLweBits maxBeta
          let okD := Dual.certifyDualLowerBound red.sourceLWE opts.model reqLweBits maxBeta
          let okB := CodedBKW.certifyLowerBound red.sourceLWE reqLweBits splitBitsB
          IO.println s!"End-to-End LWR Certified Check ({opts.model.name}, β ∈ [40, {maxBeta}]):"
          IO.println s!"  Reduction      : {red.theoremName}"
          IO.println s!"  Target LWR     : ≥ 2^{Interval.formatRat targetLwrBits 2}"
          IO.println s!"  Req Source LWE : ≥ 2^{Interval.formatRat reqLweBits 2} (translated LWR ≥ 2^{Interval.formatRat transBits.lo 2})"
          IO.println s!"  Stat Floor OK  : {if statOk then "PASS" else "FAIL"}"
          IO.println s!"  Source uSVP    : {if okU then "PASS" else "FAIL"}"
          IO.println s!"  Source Dual    : {if okD then "PASS" else "FAIL"}"
          IO.println s!"  Source BKW     : {if okB then "PASS" else "FAIL"}"
          if statOk && okU && okD && okB then
            IO.println "  Status         : CERTIFIED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitLWRCertificate opts.lwrParams mode opts.model reqLweBits maxBeta defaultPrec (some targetLwrBits)
              IO.FS.writeFile path src
              IO.println s!"  Certificate    : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status         : REJECTED"
            return 2
  | "find-params" :: goal :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: find-params requires --bits <target>"; return 1
      | some target =>
        let certPrec : Nat := 16
        let qMode : Bool := opts.quantum || opts.model.isQuantum
        let hasLin := decide (0 < opts.model.linearSlopeLower)
        let fastUsvp := hasLin && opts.model.progCGuard certPrec
        let certifyLWEUnbounded (p : LWEParams) (bTarget : Rat) : Bool :=
          if !checkBlockBinaryFreeHints p opts.model bTarget true qMode maxBetaGlobal 120 certPrec then false
          else
            let pNorm := p.normalize certPrec
            let rawSplit : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
            let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
            let effSplit : Rat := if qMode then splitBits / 2 else splitBits
            let gbOm : Rat := if qMode then 1 else 2
            let gbAmp : Rat := if qMode then 1 / 2 else 1
            let gbBlockBinOk : Bool := match pNorm.xs with
              | .blockBinary numBlocks blockLen =>
                if 0 < numBlocks && 2 ≤ blockLen && AroraGB.isDiscreteGaussian pNorm.xe &&
                   0 ≤ (pNorm.xe.varianceInterval (pNorm.m.getD pNorm.n) certPrec).lo then
                  let hBlk := ((Interval.ofNat blockLen).log2 certPrec).lo
                  0 < hBlk && AroraGB.certifyBlockBinaryTailCutGBLowerBound p numBlocks blockLen
                    bTarget hBlk (if qMode then 1 / 2 else 1) gbOm gbAmp certPrec
                else false
              | _ => false
            let gbOk := (match AroraGB.boundedEquationsAt pNorm pNorm.n certPrec with
              | none =>
                0 ≤ (pNorm.xe.varianceInterval (pNorm.m.getD pNorm.n) certPrec).lo &&
                (AroraGB.certifyTailCutGaussianAlgebraicLowerBound p bTarget effSplit 1 gbOm gbAmp certPrec ||
                 AroraGB.certifyFiniteSampleTailCutGBLowerBound p bTarget effSplit 1 gbOm gbAmp none certPrec)
              | some _ =>
                AroraGB.certifySteinerHybridGBFullLowerBound p bTarget effSplit 1 gbOm none certPrec ||
                AroraGB.certifySteinerHybridGBLowerBound p bTarget effSplit 1 gbOm none certPrec) || gbBlockBinOk
            let suppOk := match Guess.exactSupportLog2 pNorm.xs pNorm.n certPrec with
              | none =>
                Guess.certifyAnySecretGuessLowerBound p bTarget splitBits qMode certPrec
              | some _ =>
                if qMode then
                  Guess.certifySupportLowerBound p bTarget true certPrec &&
                  Guess.certifyQuantumMITMAndRep0LowerBound p bTarget certPrec
                else
                  Guess.certifySupportLowerBound p bTarget false certPrec &&
                  Guess.certifyMITMAndRep0LowerBound p bTarget certPrec
            let okU :=
              if fastUsvp then
                PrimalUSVP.certifyLowerBoundTrulyUnbounded p opts.model bTarget true 16 certPrec ||
                PrimalUSVP.certifyLowerBoundTrulyUnbounded p opts.model bTarget false 16 certPrec
              else
                PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded p opts.model bTarget true 16 certPrec ||
                PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded p opts.model bTarget false 16 certPrec
            let okBdd :=
              if hasLin then
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded p opts.model bTarget true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded p opts.model bTarget false 16 16 certPrec
              else
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded p opts.model bTarget true 16 16 certPrec ||
                PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded p opts.model bTarget false 16 16 certPrec
            let okPlainDual :=
              Dual.certifyDualAllModelsTrulyUnbounded p opts.model bTarget (99 / 100) 16 certPrec &&
              Dual.certifyDualHybridAllModelsTrulyUnbounded p opts.model bTarget effSplit (99 / 100) 8 16 certPrec
            let pExp : Rat := 2076 / 10000
            let okDual :=
              if okPlainDual then true
              else
                let hShanRaw := max splitBits (pNorm.xs.jointShannonLowerBits pNorm.n certPrec)
                let hShanBits := if qMode then hShanRaw / 2 else hShanRaw
                let mPen : Rat := if qMode then 1 else 3 / 2
                (Dual.certifyDualAllRhoAllModelsTrulyUnbounded p opts.model bTarget pExp 1 (99 / 100) 16 certPrec &&
                 Dual.certifyDualHybridAllRhoAllModelsTrulyUnbounded p opts.model bTarget effSplit hShanBits mPen pExp 1 (99 / 100) 8 16 certPrec) ||
                (let rhoM : Rat := if opts.model.sieveRhoLower > 1 then opts.model.sieveRhoLower else 1
                 Dual.certifyDualLowerBoundAmortizedTrulyUnbounded p opts.model bTarget pExp (99 / 100) 16 certPrec rhoM &&
                 Dual.certifyDualHybridLowerBoundAmortizedTrulyUnbounded p opts.model bTarget effSplit hShanBits mPen pExp (99 / 100) 8 16 certPrec rhoM)
            let okMslsc :=
              if !opts.withMSLSC then true
              else
                let rawFolded : Rat := pNorm.xs.foldedModMinEntropyBits pNorm.n certPrec
                let rawFoldedGe3 : Rat := pNorm.xs.foldedModGe3MinEntropyBits pNorm.n certPrec
                let foldedBits : Rat := if rawFolded ≤ 0 then 1 / 1000000 else rawFolded
                let foldedGe3Bits : Rat := if rawFoldedGe3 ≤ 0 then 1 / 1000000 else rawFoldedGe3
                let effFolded : Rat := if qMode then foldedBits / 2 else foldedBits
                let mslscCap : Rat := if qMode then 1 / 2 else 1
                let mslscMin : Rat := min effFolded mslscCap
                let mslscHScale : Rat := if qMode then 1 / 2 else 1
                let mslscRho : Rat := if opts.model.sieveRhoLower > 1 then opts.model.sieveRhoLower else 1
                Dual.certifyDualMSLSCRotCoupledAllRhoAllModelsTrulyUnbounded p opts.model bTarget
                  foldedBits foldedGe3Bits mslscHScale pExp 1 (99 / 100) 8 16 certPrec ||
                Dual.certifyDualMSLSCRotAllRhoAllModelsTrulyUnbounded p opts.model bTarget mslscMin pExp 1 (99 / 100) 8 16 certPrec ||
                Dual.certifyDualMSLSCRotTrulyUnbounded p opts.model bTarget mslscMin pExp (99 / 100) 8 16 certPrec mslscRho
            let okPhyb :=
              if !opts.withPrimalHybrid then true
              else PrimalHybrid.certifyPrimalHybridCompleteUnbounded p opts.model bTarget splitBits (1 / 2) true 16 16 16 certPrec gbAmp
            let okBkw :=
              if qMode then CodedBKW.certifyQuantumLowerBound p bTarget splitBits (99 / 100) certPrec
              else CodedBKW.certifyLowerBound p bTarget splitBits (99 / 100) certPrec
            okU && okBdd && okDual && okMslsc && okPhyb && okBkw && gbOk && suppOk
        let emitIfRequested (p : LWEParams) (bTarget : Rat) : IO Unit := do
          match opts.emitCertPath with
          | none => pure ()
          | some path =>
            let pNorm := p.normalize certPrec
            let rawSplit : Rat := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
            let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
            let effSplit : Rat := if qMode then splitBits / 2 else splitBits
            let gbActive := (AroraGB.boundedEquationsAt pNorm pNorm.n certPrec).isSome
            let suppActive := (Guess.exactSupportLog2 pNorm.xs pNorm.n certPrec).isSome
            let uUnbD :=
              if fastUsvp then PrimalUSVP.certifyLowerBoundTrulyUnbounded p opts.model bTarget true 16 certPrec
              else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded p opts.model bTarget true 16 certPrec
            let bUnbD :=
              if hasLin then PrimalHybrid.certifyBDDLowerBoundTrulyUnbounded p opts.model bTarget true 16 16 certPrec
              else PrimalHybrid.certifyBDDLowerBoundAllModelsTrulyUnbounded p opts.model bTarget true 16 16 certPrec
            let useUnbD := uUnbD && bUnbD
            let okPlainDual :=
              Dual.certifyDualAllModelsTrulyUnbounded p opts.model bTarget (99 / 100) 16 certPrec &&
              Dual.certifyDualHybridAllModelsTrulyUnbounded p opts.model bTarget effSplit (99 / 100) 8 16 certPrec
            let amortArg : Option (Rat × Rat × Rat × Rat) :=
              if okPlainDual then none
              else
                let hShanRaw := max splitBits (pNorm.xs.jointShannonLowerBits pNorm.n certPrec)
                let hShanBits := if qMode then hShanRaw / 2 else hShanRaw
                let mPen : Rat := if qMode then 1 else 3 / 2
                let pExp : Rat := 2076 / 10000
                let allRho :=
                  Dual.certifyDualAllRhoAllModelsTrulyUnbounded p opts.model bTarget pExp 1 (99 / 100) 16 certPrec &&
                  Dual.certifyDualHybridAllRhoAllModelsTrulyUnbounded p opts.model bTarget effSplit hShanBits mPen pExp 1 (99 / 100) 8 16 certPrec
                let rhoM : Rat :=
                  if !allRho && opts.model.sieveRhoLower > 1 then opts.model.sieveRhoLower else 1
                some (hShanBits, mPen, pExp, rhoM)
            let src := Certificate.emitAllUnboundedCertificate p opts.model bTarget none true
              effSplit (99 / 100) 8 16 16 certPrec 24 gbActive suppActive amortArg qMode opts.withMSLSC useUnbD opts.withPrimalHybrid
            IO.FS.writeFile path src
            IO.println s!"  Certificate     : wrote {path}"
        let evalSec (p : LWEParams) (forceTight : Bool := false) : Rat :=
          let rep :=
            if opts.quantum then estimateQuantum p false defaultPrec opts.maxMem (opts.tightSearch || forceTight) opts.simulator opts.qram
            else if opts.tightSearch || forceTight then
              estimateTight p opts.model opts.simulator defaultPrec opts.maxMem
            else
              let u := summarizeUSVP (PrimalUSVP.estimate p opts.model)
              let d := summarizeDual (Dual.estimateDual p opts.model)
              { params := p, mode := "search", costModel := opts.model, attacks := [u, d] }
          match rep.minRopLog2 with
          | none => 10000
          | some b => b.lo
        let meetsTarget (p : LWEParams) (forceTight : Bool := false) : Bool :=
          evalSec p forceTight ≥ target && (!opts.certifyParams || certifyLWEUnbounded p target)
        let goalEff := if goal.toLower == "lpn-min-weight" then "lpn-min-noise" else goal.toLower
        match goalEff with
        | "max-logq" =>
          -- Binary search for largest `logQ ∈ [8, 1024]` where `meetsTarget(q = 2^logQ)` holds
          let rec bsearchQ (lo hi best : Nat) : Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand := { opts.params with q := 2 ^ mid }
              if meetsTarget cand then
                bsearchQ (mid + 1) hi mid
              else
                if mid ≤ lo then best else bsearchQ lo (mid - 1) best
          termination_by hi + 1 - lo
          let bestLogQ := bsearchQ 8 1024 0
          let bestP := { opts.params with q := 2 ^ bestLogQ }
          let bestSec := evalSec bestP
          let certOk := if opts.certifyParams then certifyLWEUnbounded bestP target else false
          if opts.jsonOutput then
            IO.println ("{" ++ s!"\"goal\": \"max-logq\", \"n\": {opts.params.n}, \"target_bits\": {Interval.formatRat target 2}, \"max_logq\": {bestLogQ}, \"achieved_bits\": {Interval.formatRat bestSec 2}, \"certified_unbounded\": {certOk}" ++ "}")
          else
            IO.println s!"Parameter Search (max-logq, n={opts.params.n}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
            IO.println s!"  Maximum log₂(q) : {bestLogQ} (q = 2^{bestLogQ})"
            IO.println s!"  Certified bits  : ≥ {Interval.formatRat bestSec 2}"
            if opts.certifyParams then
              IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
          if opts.certifyParams && certOk then emitIfRequested bestP target
          return 0
        | "min-n" =>
          if opts.params.ringDegree > 1 then
            let ringCands : List Nat := [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536]
            let foundOpt := ringCands.find? fun deg =>
              let k := max 1 opts.params.moduleRank
              let cand := { opts.params with n := k * deg, ringDegree := deg }
              meetsTarget cand
            match foundOpt with
            | none =>
              IO.eprintln "No power-of-2 ring degree ≤ 65536 meets the target."
              return 2
            | some deg =>
              let k := max 1 opts.params.moduleRank
              let cand := { opts.params with n := k * deg, ringDegree := deg }
              let sec := evalSec cand
              let certOk := if opts.certifyParams then certifyLWEUnbounded cand target else false
              if opts.jsonOutput then
                IO.println ("{" ++ s!"\"goal\": \"min-n\", \"q\": {opts.params.q}, \"target_bits\": {Interval.formatRat target 2}, \"min_ring_degree\": {deg}, \"min_n\": {k * deg}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
              else
                IO.println s!"Parameter Search (min-n RLWE/MLWE, q={opts.params.q}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
                IO.println s!"  Minimum ring N  : {deg} (n = {k * deg})"
                IO.println s!"  Certified bits  : ≥ {Interval.formatRat sec 2}"
                if opts.certifyParams then
                  IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
              if opts.certifyParams && certOk then emitIfRequested cand target
              return 0
          else
            let rec bsearchN (lo hi best : Nat) : Nat :=
              if lo > hi then best
              else
                let mid := (lo + hi) / 2
                let cand := { opts.params with n := mid }
                if meetsTarget cand then
                  if mid ≤ lo then mid else bsearchN lo (mid - 1) mid
                else
                  bsearchN (mid + 1) hi best
            termination_by hi + 1 - lo
            let bestN := bsearchN 64 16384 0
            let bestP := { opts.params with n := bestN }
            let sec := evalSec bestP
            let certOk := if opts.certifyParams then certifyLWEUnbounded bestP target else false
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"min-n\", \"q\": {opts.params.q}, \"target_bits\": {Interval.formatRat target 2}, \"min_n\": {bestN}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"Parameter Search (min-n, q={opts.params.q}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Minimum n       : {bestN}"
              IO.println s!"  Certified bits  : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then emitIfRequested bestP target
            return 0
        | "min-h" =>
          -- Synthesize minimum safe Hamming weight `h` (sparse or block-sparse FHE secret!)
          let n := opts.params.n
          let isBlock := opts.params.xs.blockSparseParams.isSome
          let isBlockTern := match opts.params.xs with | .blockTernary _ _ => true | _ => false
          let isSparseBin := match opts.params.xs with
            | .sparseTernary _ 0 => true
            | .uniform 0 1 => true
            | _ => false
          let mkCandH (h : Nat) : LWEParams :=
            if isBlock then
              let bLen := max 2 (n / max 1 h)
              let d := if isBlockTern then NoiseDist.blockTernary h bLen else NoiseDist.blockBinary h bLen
              { opts.params with xs := d }
            else if isSparseBin then
              { opts.params with xs := NoiseDist.sparseBinary h }
            else
              let pCnt := h / 2
              { opts.params with xs := .sparseTernary pCnt (h - pCnt) }
          let kindLabel :=
            if isBlock then (if isBlockTern then "block-ternary" else "block-binary")
            else if isSparseBin then "sparse-binary" else "sparse-ternary"
          let bestHOpt : Option Nat :=
            if isBlock then
              -- Exact divisors `k | n` with `4 ≤ k ≤ n / 2`
              let rec buildDivs (k : Nat) (acc : List Nat) (fuel : Nat) : List Nat :=
                match fuel with
                | 0 => acc.reverse
                | f + 1 =>
                  if k * 2 > n then acc.reverse
                  else if n % k == 0 then buildDivs (k + 1) (k :: acc) f
                  else buildDivs (k + 1) acc f
              let divs := buildDivs 4 [] (n + 1)
              divs.find? fun k => meetsTarget (mkCandH k) true
            else
              let hiH := max 8 (n / 2)
              let rec bsearchH (lo hi : Nat) (best : Option Nat) : Option Nat :=
                if lo > hi then best
                else
                  let mid := (lo + hi) / 2
                  let hEff := if isSparseBin then mid else max 4 ((mid / 2) * 2)
                  if meetsTarget (mkCandH hEff) true then
                    if mid ≤ lo then some hEff else bsearchH lo (mid - 1) (some hEff)
                  else
                    bsearchH (mid + 1) hi best
              termination_by hi + 1 - lo
              bsearchH 4 hiH none
          match bestHOpt with
          | none =>
            IO.eprintln s!"No {kindLabel} Hamming weight ≤ {n / 2} meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestH =>
            let bestP := mkCandH bestH
            let sec := evalSec bestP true
            let certOk := if opts.certifyParams then certifyLWEUnbounded bestP target else false
            let blockStr := if isBlock then s!" (block_len={n / max 1 bestH})" else ""
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"min-h\", \"kind\": \"{kindLabel}\", \"n\": {n}, \"q\": {opts.params.q}, \"target_bits\": {Interval.formatRat target 2}, \"min_h\": {bestH}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"Parameter Search (min-h {kindLabel}, n={n}, q={opts.params.q}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Minimum weight h: {bestH}{blockStr}"
              IO.println s!"  Tight bits      : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then emitIfRequested bestP target
            return 0
        | "lwr-max-p" =>
          match parseLWRMode opts with
          | .error e => IO.eprintln s!"Error: {e}"; return 1
          | .ok mode =>
            let computeLwrReqBits (red : LWR.LWRReduction) : Rat :=
              let statMargin : Rat := match red.statFloorBits with
                | none => 0
                | some sf => if sf.lo ≥ target + 10 then 1 / 100 else if sf.lo ≥ target + 4 then 1 / 10 else 1
              let base := target + red.multLossLog2.hi + statMargin
              if red.epsExponent > 0 then base / red.epsExponent else base
            let evalLWRMaxP (lp : LWR.LWRParams) : (Bool × Rat × Bool) :=
              let rep :=
                if opts.tightSearch then estimateLWRTight lp mode opts.model opts.simulator defaultPrec opts.maxMem
                else estimateLWRFull lp mode opts.model false defaultPrec opts.maxMem
              if !rep.reduction.valid then (false, 0, false)
              else
                let secLo := match rep.lwrSecurityBits with | none => 10000 | some s => s.lo
                if secLo < target then (false, secLo, false)
                else if !opts.certifyParams then (true, secLo, false)
                else
                  let redCert := LWR.reduceLWR lp mode certPrec
                  let reqLwe := computeLwrReqBits redCert
                  let trans := LWR.translateSecurityBits redCert (Interval.point reqLwe) certPrec
                  let okCert := redCert.valid && trans.lo ≥ target && certifyLWEUnbounded redCert.sourceLWE reqLwe
                  (okCert, secLo, okCert)
            let maxLogP := max 2 (opts.lwrParams.q.log2 - 1)
            let rec bsearchP (lo hi : Nat) (best : Option (Nat × Rat × Bool)) : Option (Nat × Rat × Bool) :=
              if lo > hi then best
              else
                let mid := (lo + hi) / 2
                let cand : LWR.LWRParams := { opts.lwrParams with p := 2 ^ mid }
                let (ok, sec, cOk) := evalLWRMaxP cand
                if ok then bsearchP (mid + 1) hi (some (mid, sec, cOk))
                else if mid ≤ lo then best else bsearchP lo (mid - 1) best
            termination_by hi + 1 - lo
            match bsearchP 2 maxLogP none with
            | none =>
              IO.eprintln s!"No rounded modulus p = 2^k < q meets ≥ {Interval.formatRat target 2} LWR bits."
              return 2
            | some (bestLogP, sec, cOk) =>
              let bestLP : LWR.LWRParams := { opts.lwrParams with p := 2 ^ bestLogP }
              if opts.jsonOutput then
                IO.println ("{" ++ s!"\"goal\": \"lwr-max-p\", \"n\": {bestLP.n}, \"q\": {bestLP.q}, \"max_logp\": {bestLogP}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {cOk}" ++ "}")
              else
                IO.println s!"LWR Parameter Search (lwr-max-p, n={bestLP.n}, q={bestLP.q}, mode={opts.lwrModeName}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
                IO.println s!"  Maximum log₂(p) : {bestLogP} (p = 2^{bestLogP})"
                IO.println s!"  Implied LWR bits: ≥ {Interval.formatRat sec 2}"
                if opts.certifyParams then
                  IO.println s!"  Unbounded Cert  : {if cOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
              if opts.certifyParams && cOk then
                match opts.emitCertPath with
                | none => pure ()
                | some path =>
                  let red := LWR.reduceLWR bestLP mode certPrec
                  let reqLwe := computeLwrReqBits red
                  let src := Certificate.emitLWRUnboundedCertificate bestLP mode opts.model reqLwe none certPrec 24 (some target) qMode
                  IO.FS.writeFile path src
                  IO.println s!"  Certificate     : wrote {path}"
              return 0
        | "lwr-min-n" =>
          match parseLWRMode opts with
          | .error e => IO.eprintln s!"Error: {e}"; return 1
          | .ok mode =>
            let computeLwrReqBits (red : LWR.LWRReduction) : Rat :=
              let statMargin : Rat := match red.statFloorBits with
                | none => 0
                | some sf => if sf.lo ≥ target + 10 then 1 / 100 else if sf.lo ≥ target + 4 then 1 / 10 else 1
              let base := target + red.multLossLog2.hi + statMargin
              if red.epsExponent > 0 then base / red.epsExponent else base
            let evalLWRMinN (lp : LWR.LWRParams) : (Bool × Rat × Bool) :=
              let rep :=
                if opts.tightSearch then estimateLWRTight lp mode opts.model opts.simulator defaultPrec opts.maxMem
                else estimateLWRFull lp mode opts.model false defaultPrec opts.maxMem
              if !rep.reduction.valid then (false, 0, false)
              else
                let secLo := match rep.lwrSecurityBits with | none => 10000 | some s => s.lo
                if secLo < target then (false, secLo, false)
                else if !opts.certifyParams then (true, secLo, false)
                else
                  let redCert := LWR.reduceLWR lp mode certPrec
                  let reqLwe := computeLwrReqBits redCert
                  let trans := LWR.translateSecurityBits redCert (Interval.point reqLwe) certPrec
                  let okCert := redCert.valid && trans.lo ≥ target && certifyLWEUnbounded redCert.sourceLWE reqLwe
                  (okCert, secLo, okCert)
            let rec bsearchLN (lo hi : Nat) (best : Option (Nat × Rat × Bool)) : Option (Nat × Rat × Bool) :=
              if lo > hi then best
              else
                let mid := (lo + hi) / 2
                let cand : LWR.LWRParams := { opts.lwrParams with n := mid }
                let (ok, sec, cOk) := evalLWRMinN cand
                if ok then
                  if mid ≤ lo then some (mid, sec, cOk) else bsearchLN lo (mid - 1) (some (mid, sec, cOk))
                else bsearchLN (mid + 1) hi best
            termination_by hi + 1 - lo
            match bsearchLN 64 4096 none with
            | none =>
              IO.eprintln s!"No LWR dimension n ≤ 4096 meets ≥ {Interval.formatRat target 2} bits."
              return 2
            | some (bestN, sec, cOk) =>
              let bestLP : LWR.LWRParams := { opts.lwrParams with n := bestN }
              if opts.jsonOutput then
                IO.println ("{" ++ s!"\"goal\": \"lwr-min-n\", \"q\": {bestLP.q}, \"p\": {bestLP.p}, \"min_n\": {bestN}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {cOk}" ++ "}")
              else
                IO.println s!"LWR Parameter Search (lwr-min-n, q={bestLP.q}, p={bestLP.p}, mode={opts.lwrModeName}, model={opts.model.name}, target ≥ {Interval.formatRat target 2} bits):"
                IO.println s!"  Minimum LWR n   : {bestN}"
                IO.println s!"  Implied LWR bits: ≥ {Interval.formatRat sec 2}"
                if opts.certifyParams then
                  IO.println s!"  Unbounded Cert  : {if cOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
              if opts.certifyParams && cOk then
                match opts.emitCertPath with
                | none => pure ()
                | some path =>
                  let red := LWR.reduceLWR bestLP mode certPrec
                  let reqLwe := computeLwrReqBits red
                  let src := Certificate.emitLWRUnboundedCertificate bestLP mode opts.model reqLwe none certPrec 24 (some target) qMode
                  IO.FS.writeFile path src
                  IO.println s!"  Certificate     : wrote {path}"
              return 0
        | "ntru-max-q" =>
          let mEff : RedCostModel :=
            if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
          let qEff : Bool := opts.quantum || mEff.isQuantum
          let simEff : SimulatorKind :=
            if opts.explicitSim then opts.simulator
            else if opts.quantum then SimulatorKind.pnjBkz 0 else .gsa
          let evalNTRU (np : NTRU.NTRUParams) : Rat :=
            let u := NTRU.estimateUSVP np mEff simEff
            if u.found && u.ropLog2.lo < target then u.ropLog2.lo
            else
              let d := NTRU.estimateDSD np mEff simEff
              if d.found && d.ropLog2.lo < target then d.ropLog2.lo
              else
                let rep : NTRU.NTRUEstimateReport :=
                  if opts.quantum then NTRU.estimateQuantum np opts.tightSearch mEff simEff opts.qram
                  else if opts.tightSearch then NTRU.estimateTight np mEff simEff
                  else
                    let b := NTRU.summarizeHybrid (NTRU.estimateBDD np mEff simEff)
                    { params := np, mode := "search", costModel := mEff, sim := simEff,
                      attacks := [NTRU.summarizeUSVP u, b, NTRU.summarizeDSD d] }
                match rep.minRopLog2 with
                | none => 10000
                | some b => b.lo
          let certNTRU (np : NTRU.NTRUParams) : Bool :=
            let okPre := NTRU.precomputeGuard np certPrec
            if !okPre then false
            else
              let pNorm := np.normalize certPrec
              let rawH := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
              let hSp := if rawH ≤ 0 then 1 / 1000000 else rawH
              let gSc : Rat := if qEff then 1 / 2 else 1
              let useRot := np.ntruType != .matrix
              let okHyb := !opts.withHybrid ||
                NTRU.certifyHybridUnbounded np mEff target hSp gSc useRot 16 16 16 certPrec gSc ||
                NTRU.certifyHybridUnbounded np mEff target hSp gSc useRot 8 16 16 certPrec gSc
              let okMitm := !opts.withMITM || NTRU.certifyMITMAndSupportUnbounded np target qEff certPrec
              if opts.provableCert then
                NTRU.certifyUSVPProvableProfileUnbounded np mEff target 16 certPrec && okHyb && okMitm
              else
                NTRU.certifyUSVPUnbounded np mEff target 16 certPrec &&
                NTRU.certifyBDDUnbounded np mEff target 16 16 certPrec && okHyb && okMitm
          let rec bsearchNQ (lo hi : Nat) (best : Option Nat) : Option Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand : NTRU.NTRUParams := { opts.ntruParams with q := 2 ^ mid, m := opts.ntruParams.n }
              let ok := evalNTRU cand ≥ target && (!opts.certifyParams || certNTRU cand)
              if ok then bsearchNQ (mid + 1) hi (some mid)
              else if mid ≤ lo then best else bsearchNQ lo (mid - 1) best
          termination_by hi + 1 - lo
          match bsearchNQ 8 256 none with
          | none =>
            IO.eprintln s!"No NTRU modulus q = 2^k (k ≥ 8) meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestLogQ =>
            let bestP : NTRU.NTRUParams := { opts.ntruParams with q := 2 ^ bestLogQ, m := opts.ntruParams.n }
            let sec := evalNTRU bestP
            let certOk := if opts.certifyParams then certNTRU bestP else false
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"ntru-max-q\", \"n\": {bestP.n}, \"ntru_type\": \"{bestP.ntruType.name}\", \"target_bits\": {Interval.formatRat target 2}, \"max_logq\": {bestLogQ}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"NTRU Parameter Search (ntru-max-q, n={bestP.n}, type={bestP.ntruType.name}, model={mEff.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Maximum log₂(q) : {bestLogQ} (q = 2^{bestLogQ})"
              IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then
              match opts.emitCertPath with
              | none => pure ()
              | some path =>
                let okDsd := !opts.provableCert && NTRU.certifyDSDUnbounded bestP mEff target 16 certPrec
                let src := Certificate.emitNTRUUnboundedCertificate bestP mEff target opts.provableCert (!opts.provableCert) okDsd 16 certPrec opts.withHybrid opts.withMITM qEff
                IO.FS.writeFile path src
                IO.println s!"  Certificate     : wrote {path}"
            return 0
        | "ntru-min-n" =>
          let mEff : RedCostModel :=
            if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
          let qEff : Bool := opts.quantum || mEff.isQuantum
          let simEff : SimulatorKind :=
            if opts.explicitSim then opts.simulator
            else if opts.quantum then SimulatorKind.pnjBkz 0 else .gsa
          let distValid (d : NoiseDist) (nVal : Nat) : Bool :=
            match d with
            | .sparseTernary a b => a + b ≤ nVal
            | .sparseBinomial _ h => h ≤ nVal
            | _ => true
          let evalNTRU (np : NTRU.NTRUParams) : Rat :=
            let u := NTRU.estimateUSVP np mEff simEff
            if u.found && u.ropLog2.lo < target then u.ropLog2.lo
            else
              let d := NTRU.estimateDSD np mEff simEff
              if d.found && d.ropLog2.lo < target then d.ropLog2.lo
              else
                let rep : NTRU.NTRUEstimateReport :=
                  if opts.quantum then NTRU.estimateQuantum np opts.tightSearch mEff simEff opts.qram
                  else if opts.tightSearch then NTRU.estimateTight np mEff simEff
                  else
                    let b := NTRU.summarizeHybrid (NTRU.estimateBDD np mEff simEff)
                    { params := np, mode := "search", costModel := mEff, sim := simEff,
                      attacks := [NTRU.summarizeUSVP u, b, NTRU.summarizeDSD d] }
                match rep.minRopLog2 with
                | none => 10000
                | some b => b.lo
          let certNTRU (np : NTRU.NTRUParams) : Bool :=
            let okPre := NTRU.precomputeGuard np certPrec
            if !okPre then false
            else
              let pNorm := np.normalize certPrec
              let rawH := pNorm.xs.jointMinEntropyBits pNorm.n certPrec
              let hSp := if rawH ≤ 0 then 1 / 1000000 else rawH
              let gSc : Rat := if qEff then 1 / 2 else 1
              let useRot := np.ntruType != .matrix
              let okHyb := !opts.withHybrid ||
                NTRU.certifyHybridUnbounded np mEff target hSp gSc useRot 16 16 16 certPrec gSc ||
                NTRU.certifyHybridUnbounded np mEff target hSp gSc useRot 8 16 16 certPrec gSc
              let okMitm := !opts.withMITM || NTRU.certifyMITMAndSupportUnbounded np target qEff certPrec
              if opts.provableCert then
                NTRU.certifyUSVPProvableProfileUnbounded np mEff target 16 certPrec && okHyb && okMitm
              else
                NTRU.certifyUSVPUnbounded np mEff target 16 certPrec &&
                NTRU.certifyBDDUnbounded np mEff target 16 16 certPrec && okHyb && okMitm
          let rec bsearchNN (lo hi : Nat) (best : Option Nat) : Option Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand : NTRU.NTRUParams := { opts.ntruParams with n := mid, m := mid }
              let ok := distValid cand.xs mid && distValid cand.xe mid &&
                evalNTRU cand ≥ target && (!opts.certifyParams || certNTRU cand)
              if ok then
                if mid ≤ lo then some mid else bsearchNN lo (mid - 1) (some mid)
              else bsearchNN (mid + 1) hi best
          termination_by hi + 1 - lo
          match bsearchNN 64 4096 none with
          | none =>
            IO.eprintln s!"No NTRU dimension n ≤ 4096 meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestN =>
            let bestP : NTRU.NTRUParams := { opts.ntruParams with n := bestN, m := bestN }
            let sec := evalNTRU bestP
            let certOk := if opts.certifyParams then certNTRU bestP else false
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"ntru-min-n\", \"q\": {bestP.q}, \"ntru_type\": \"{bestP.ntruType.name}\", \"target_bits\": {Interval.formatRat target 2}, \"min_n\": {bestN}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"NTRU Parameter Search (ntru-min-n, q={bestP.q}, type={bestP.ntruType.name}, model={mEff.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Minimum NTRU n  : {bestN}"
              IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then
              match opts.emitCertPath with
              | none => pure ()
              | some path =>
                let okDsd := !opts.provableCert && NTRU.certifyDSDUnbounded bestP mEff target 16 certPrec
                let src := Certificate.emitNTRUUnboundedCertificate bestP mEff target opts.provableCert (!opts.provableCert) okDsd 16 certPrec opts.withHybrid opts.withMITM qEff
                IO.FS.writeFile path src
                IO.println s!"  Certificate     : wrote {path}"
            return 0
        | "sis-max-bound" =>
          let mEff : RedCostModel :=
            if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
          let qEff : Bool := opts.quantum || mEff.isQuantum
          let shapeEff : SIS.SISShapeModel :=
            if opts.explicitSim then simToSISShape opts.simulator
            else if opts.useLGSA || opts.quantum then .lgsa else .gsa
          let splitUseD4f : Bool := !opts.noD4f
          let evalSIS (sp : SIS.SISParams) : Rat :=
            let rep :=
              if opts.quantum then SIS.estimateQuantum sp opts.tightSearch mEff shapeEff
              else if opts.tightSearch then SIS.estimateTight sp mEff shapeEff
              else SIS.estimateFull sp mEff shapeEff
            match rep.bestRopLog2 with
            | none => 10000
            | some b => b.lo
          let certSIS (sp : SIS.SISParams) : Bool :=
            match sp.norm with
            | .l2 =>
              if sp.lengthBound > (sp.q : Rat) then
                SIS.certifyLargeNormUnbounded sp mEff target (99 / 100) 16 certPrec
              else if opts.provableCert then
                SIS.certifyEuclideanProvableUnbounded sp mEff target opts.unboundedM 16 certPrec
              else
                SIS.certifyEuclideanUnbounded sp mEff target opts.unboundedM 16 certPrec
            | .linf =>
              let okB :=
                if opts.provableCert then SIS.certifyInfinityProvableUnbounded sp mEff target (99 / 100) 16 certPrec
                else if opts.useLGSA then SIS.certifyInfinityLGSAUnbounded sp mEff target (99 / 100) 16 certPrec
                else SIS.certifyInfinityUnbounded sp mEff target (99 / 100) 16 certPrec
              let okW := !opts.withWagner || SIS.certifyWagnerSISUnbounded sp target qEff certPrec
              let okS := !opts.withSplitSieve || SIS.certifySplitSieveUnbounded sp mEff target splitUseD4f 16 certPrec qEff
              okB && okW && okS
          let maxB : Nat :=
            match opts.sisParams.norm with
            | .linf => max 1 ((opts.sisParams.q - 1) / 2 - 1)
            | .l2 => max 1 (opts.sisParams.q - 1)
          let rec bsearchB (lo hi : Nat) (best : Option Nat) : Option Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand : SIS.SISParams := { opts.sisParams with lengthBound := (mid : Rat) }
              let ok := evalSIS cand ≥ target && (!opts.certifyParams || certSIS cand)
              if ok then bsearchB (mid + 1) hi (some mid)
              else if mid ≤ lo then best else bsearchB lo (mid - 1) best
          termination_by hi + 1 - lo
          match bsearchB 1 maxB none with
          | none =>
            IO.eprintln s!"No SIS length bound B ≥ 1 meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestB =>
            let bestP : SIS.SISParams := { opts.sisParams with lengthBound := (bestB : Rat) }
            let sec := evalSIS bestP
            let certOk := if opts.certifyParams then certSIS bestP else false
            let normStr := match bestP.norm with | .l2 => "2" | .linf => "oo"
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"sis-max-bound\", \"n\": {bestP.n}, \"q\": {bestP.q}, \"m\": {bestP.effectiveM}, \"norm\": \"{normStr}\", \"target_bits\": {Interval.formatRat target 2}, \"max_bound\": {bestB}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"SIS Parameter Search (sis-max-bound, n={bestP.n}, q={bestP.q}, m={bestP.effectiveM}, norm={normStr}, model={mEff.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Maximum bound B : {bestB}"
              IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then
              match opts.emitCertPath with
              | none => pure ()
              | some path =>
                let src := Certificate.emitSISUnboundedCertificate bestP mEff target opts.provableCert opts.unboundedM (99 / 100) 16 certPrec opts.useLGSA (bestP.norm == .linf && opts.withWagner) (bestP.norm == .linf && opts.withSplitSieve) qEff splitUseD4f
                IO.FS.writeFile path src
                IO.println s!"  Certificate     : wrote {path}"
            return 0
        | "sis-min-n" =>
          let mEff : RedCostModel :=
            if opts.quantum && !opts.explicitModel then RedCostModel.BCSS23_d4f else opts.model
          let qEff : Bool := opts.quantum || mEff.isQuantum
          let shapeEff : SIS.SISShapeModel :=
            if opts.explicitSim then simToSISShape opts.simulator
            else if opts.useLGSA || opts.quantum then .lgsa else .gsa
          let splitUseD4f : Bool := !opts.noD4f
          let mkCandN (nVal : Nat) : SIS.SISParams :=
            let mScaled : Option Nat := match opts.sisParams.m with
              | none => none
              | some m0 =>
                let n0 := max 1 opts.sisParams.n
                some (max (nVal + 1) (m0 * nVal / n0))
            { opts.sisParams with n := nVal, m := mScaled }
          let evalSIS (sp : SIS.SISParams) : Rat :=
            let rep :=
              if opts.quantum then SIS.estimateQuantum sp opts.tightSearch mEff shapeEff
              else if opts.tightSearch then SIS.estimateTight sp mEff shapeEff
              else SIS.estimateFull sp mEff shapeEff
            match rep.bestRopLog2 with
            | none => 10000
            | some b => b.lo
          let certSIS (sp : SIS.SISParams) : Bool :=
            match sp.norm with
            | .l2 =>
              if sp.lengthBound > (sp.q : Rat) then
                SIS.certifyLargeNormUnbounded sp mEff target (99 / 100) 16 certPrec
              else if opts.provableCert then
                SIS.certifyEuclideanProvableUnbounded sp mEff target opts.unboundedM 16 certPrec
              else
                SIS.certifyEuclideanUnbounded sp mEff target opts.unboundedM 16 certPrec
            | .linf =>
              let okB :=
                if opts.provableCert then SIS.certifyInfinityProvableUnbounded sp mEff target (99 / 100) 16 certPrec
                else if opts.useLGSA then SIS.certifyInfinityLGSAUnbounded sp mEff target (99 / 100) 16 certPrec
                else SIS.certifyInfinityUnbounded sp mEff target (99 / 100) 16 certPrec
              let okW := !opts.withWagner || SIS.certifyWagnerSISUnbounded sp target qEff certPrec
              let okS := !opts.withSplitSieve || SIS.certifySplitSieveUnbounded sp mEff target splitUseD4f 16 certPrec qEff
              okB && okW && okS
          let rec bsearchSN (lo hi : Nat) (best : Option Nat) : Option Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand := mkCandN mid
              let ok := evalSIS cand ≥ target && (!opts.certifyParams || certSIS cand)
              if ok then
                if mid ≤ lo then some mid else bsearchSN lo (mid - 1) (some mid)
              else bsearchSN (mid + 1) hi best
          termination_by hi + 1 - lo
          match bsearchSN 64 4096 none with
          | none =>
            IO.eprintln s!"No SIS dimension n ≤ 4096 meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestN =>
            let bestP := mkCandN bestN
            let sec := evalSIS bestP
            let certOk := if opts.certifyParams then certSIS bestP else false
            let normStr := match bestP.norm with | .l2 => "2" | .linf => "oo"
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"sis-min-n\", \"q\": {bestP.q}, \"m\": {bestP.effectiveM}, \"bound\": {Interval.formatRat bestP.lengthBound 4}, \"norm\": \"{normStr}\", \"target_bits\": {Interval.formatRat target 2}, \"min_n\": {bestN}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"SIS Parameter Search (sis-min-n, q={bestP.q}, bound={Interval.formatRat bestP.lengthBound 2}, norm={normStr}, model={mEff.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Minimum SIS n   : {bestN} (m={bestP.effectiveM})"
              IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then
              match opts.emitCertPath with
              | none => pure ()
              | some path =>
                let src := Certificate.emitSISUnboundedCertificate bestP mEff target opts.provableCert opts.unboundedM (99 / 100) 16 certPrec opts.useLGSA (bestP.norm == .linf && opts.withWagner) (bestP.norm == .linf && opts.withSplitSieve) qEff splitUseD4f
                IO.FS.writeFile path src
                IO.println s!"  Certificate     : wrote {path}"
            return 0
        | "lpn-min-n" =>
          let base := opts.lpnParams
          let precLPN := opts.certPrecOpt.getD 16
          let mkCandN (nVal : Nat) : LPN.LPNParams :=
            if base.m == 0 then { base with n := nVal }
            else
              let n0 := max 1 base.n
              let mScaled := max (nVal + 1) (base.m * nVal / n0)
              let noiseScaled := match base.noise with
                | .bernoulli tau => LPN.LPNNoiseModel.bernoulli tau
                | .exactWeight t0 =>
                  let tS := max 1 (min (mScaled - nVal) (t0 * nVal / n0))
                  LPN.LPNNoiseModel.exactWeight tS
                | .regularWeight t0 =>
                  let tS := max 1 (min (mScaled - nVal) (t0 * nVal / n0))
                  LPN.LPNNoiseModel.regularWeight tS
              { base with n := nVal, m := mScaled, noise := noiseScaled }
          let evalLPN (lp : LPN.LPNParams) : Rat :=
            let rep :=
              if opts.quantum then LPN.estimateQuantum lp
              else if opts.tightSearch then LPN.estimateTight lp
              else LPN.estimateFull lp
            match rep.bestRopLog2 with
            | none => 10000
            | some b => b.lo
          let certLPN (lp : LPN.LPNParams) : Bool :=
            let sd2Prec := max precLPN (if lp.m ≥ 100000 then 40 else precLPN)
            (opts.lpnNoInfo || LPN.certifyInfoTheoreticLowerBound lp target opts.quantum precLPN) &&
            (opts.lpnNoPrange || LPN.certifyPrangeUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoISD || LPN.certifyISDUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoBKW || LPN.certifyLPNBKWUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoSD2 || LPN.certifySD2Unbounded lp target opts.quantum sd2Prec)
          let hiN := max 8192 (base.n * 2)
          let rec bsearchLPN (lo hi : Nat) (best : Option Nat) : Option Nat :=
            if lo > hi then best
            else
              let mid := (lo + hi) / 2
              let cand := mkCandN mid
              let ok := evalLPN cand ≥ target && (!opts.certifyParams || certLPN cand)
              if ok then
                if mid ≤ lo then some mid else bsearchLPN lo (mid - 1) (some mid)
              else bsearchLPN (mid + 1) hi best
          termination_by hi + 1 - lo
          match bsearchLPN 32 hiN none with
          | none =>
            IO.eprintln s!"No LPN dimension n ≤ {hiN} meets ≥ {Interval.formatRat target 2} bits."
            return 2
          | some bestN =>
            let bestP := mkCandN bestN
            let sec := evalLPN bestP
            let certOk := if opts.certifyParams then certLPN bestP else false
            let mStr := if bestP.m == 0 then "oo" else toString bestP.m
            if opts.jsonOutput then
              IO.println ("{" ++ s!"\"goal\": \"lpn-min-n\", \"min_n\": {bestN}, \"m\": {if bestP.m == 0 then "null" else toString bestP.m}, \"modulus\": \"{jsonEscape bestP.modulus.name}\", \"noise\": \"{jsonEscape bestP.noise.name}\", \"target_bits\": {Interval.formatRat target 2}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
            else
              IO.println s!"LPN Parameter Search (lpn-min-n, mod={bestP.modulus.name}, noise={bestP.noise.name}, target ≥ {Interval.formatRat target 2} bits):"
              IO.println s!"  Minimum LPN n   : {bestN} (m={mStr})"
              IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
              if opts.certifyParams then
                IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
            if opts.certifyParams && certOk then
              match opts.emitCertPath with
              | none => pure ()
              | some path =>
                let src := Certificate.emitLPNUnboundedCertificate bestP target opts.quantum (!opts.lpnNoInfo) (!opts.lpnNoPrange) (!opts.lpnNoISD) (!opts.lpnNoBKW) (!opts.lpnNoSD2) precLPN
                IO.FS.writeFile path src
                IO.println s!"  Certificate     : wrote {path}"
            return 0
        | "lpn-min-noise" =>
          let base := opts.lpnParams
          let precLPN := opts.certPrecOpt.getD 16
          let evalLPN (lp : LPN.LPNParams) : Rat :=
            let rep :=
              if opts.quantum then LPN.estimateQuantum lp
              else if opts.tightSearch then LPN.estimateTight lp
              else LPN.estimateFull lp
            match rep.bestRopLog2 with
            | none => 10000
            | some b => b.lo
          let certLPN (lp : LPN.LPNParams) : Bool :=
            let sd2Prec := max precLPN (if lp.m ≥ 100000 then 40 else precLPN)
            (opts.lpnNoInfo || LPN.certifyInfoTheoreticLowerBound lp target opts.quantum precLPN) &&
            (opts.lpnNoPrange || LPN.certifyPrangeUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoISD || LPN.certifyISDUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoBKW || LPN.certifyLPNBKWUnbounded lp target opts.quantum precLPN) &&
            (opts.lpnNoSD2 || LPN.certifySD2Unbounded lp target opts.quantum sd2Prec)
          match base.noise with
          | .bernoulli _ =>
            let rec bsearchTau (lo hi : Nat) (best : Option Nat) : Option Nat :=
              if lo > hi then best
              else
                let mid := (lo + hi) / 2
                let tauCand : Rat := (mid : Rat) / 10000
                let cand := { base with noise := .bernoulli tauCand }
                let ok := evalLPN cand ≥ target && (!opts.certifyParams || certLPN cand)
                if ok then
                  if mid ≤ lo then some mid else bsearchTau lo (mid - 1) (some mid)
                else bsearchTau (mid + 1) hi best
            termination_by hi + 1 - lo
            match bsearchTau 1 4900 none with
            | none =>
              IO.eprintln s!"No Bernoulli noise rate τ ≤ 0.49 meets ≥ {Interval.formatRat target 2} bits."
              return 2
            | some bestNum =>
              let bestTau : Rat := (bestNum : Rat) / 10000
              let bestP := { base with noise := .bernoulli bestTau }
              let sec := evalLPN bestP
              let certOk := if opts.certifyParams then certLPN bestP else false
              if opts.jsonOutput then
                IO.println ("{" ++ s!"\"goal\": \"lpn-min-noise\", \"n\": {bestP.n}, \"min_tau\": {Interval.formatRat bestTau 4}, \"target_bits\": {Interval.formatRat target 2}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
              else
                IO.println s!"LPN Parameter Search (lpn-min-noise Bernoulli, n={bestP.n}, mod={bestP.modulus.name}, target ≥ {Interval.formatRat target 2} bits):"
                IO.println s!"  Minimum noise τ : {Interval.formatRat bestTau 4} ({bestNum}/10000)"
                IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
                if opts.certifyParams then
                  IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
              if opts.certifyParams && certOk then
                match opts.emitCertPath with
                | none => pure ()
                | some path =>
                  let src := Certificate.emitLPNUnboundedCertificate bestP target opts.quantum (!opts.lpnNoInfo) (!opts.lpnNoPrange) (!opts.lpnNoISD) (!opts.lpnNoBKW) (!opts.lpnNoSD2) precLPN
                  IO.FS.writeFile path src
                  IO.println s!"  Certificate     : wrote {path}"
              return 0
          | _ =>
            let isReg := base.isRegular
            let maxT := if base.m > base.n then max 1 (min (base.m - base.n) (base.m / 2)) else max 1 (base.n / 2)
            let mkCandT (tVal : Nat) : LPN.LPNParams :=
              { base with noise := if isReg then .regularWeight tVal else .exactWeight tVal }
            let rec bsearchT (lo hi : Nat) (best : Option Nat) : Option Nat :=
              if lo > hi then best
              else
                let mid := (lo + hi) / 2
                let cand := mkCandT mid
                let ok := evalLPN cand ≥ target && (!opts.certifyParams || certLPN cand)
                if ok then
                  if mid ≤ lo then some mid else bsearchT lo (mid - 1) (some mid)
                else bsearchT (mid + 1) hi best
            termination_by hi + 1 - lo
            match bsearchT 1 maxT none with
            | none =>
              IO.eprintln s!"No LPN noise weight t ≤ {maxT} meets ≥ {Interval.formatRat target 2} bits."
              return 2
            | some bestT =>
              let bestP := mkCandT bestT
              let sec := evalLPN bestP
              let certOk := if opts.certifyParams then certLPN bestP else false
              let kindStr := if isReg then "regular" else "exact"
              if opts.jsonOutput then
                IO.println ("{" ++ s!"\"goal\": \"lpn-min-noise\", \"kind\": \"{kindStr}\", \"n\": {bestP.n}, \"m\": {bestP.m}, \"min_weight\": {bestT}, \"target_bits\": {Interval.formatRat target 2}, \"achieved_bits\": {Interval.formatRat sec 2}, \"certified_unbounded\": {certOk}" ++ "}")
              else
                IO.println s!"LPN Parameter Search (lpn-min-noise {kindStr}, n={bestP.n}, m={bestP.m}, mod={bestP.modulus.name}, target ≥ {Interval.formatRat target 2} bits):"
                IO.println s!"  Minimum weight t: {bestT} ({kindStr})"
                IO.println s!"  Achieved bits   : ≥ {Interval.formatRat sec 2}"
                if opts.certifyParams then
                  IO.println s!"  Unbounded Cert  : {if certOk then "CERTIFIED UNBOUNDED (PASS)" else "FAILED"}"
              if opts.certifyParams && certOk then
                match opts.emitCertPath with
                | none => pure ()
                | some path =>
                  let src := Certificate.emitLPNUnboundedCertificate bestP target opts.quantum (!opts.lpnNoInfo) (!opts.lpnNoPrange) (!opts.lpnNoISD) (!opts.lpnNoBKW) (!opts.lpnNoSD2) precLPN
                  IO.FS.writeFile path src
                  IO.println s!"  Certificate     : wrote {path}"
              return 0
        | other =>
          IO.eprintln s!"Unknown find-params goal '{other}'. Use `max-logq`, `min-n`, `min-h`, `lwr-max-p`, `lwr-min-n`, `ntru-max-q`, `ntru-min-n`, `sis-max-bound`, `sis-min-n`, `lpn-min-n`, or `lpn-min-noise`."
          return 1
  | "certify-core" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify-core requires --bits <target>"; return 1
      | some bits =>
        let maxBeta := opts.maxBeta.getD maxBetaGlobal
        let pNorm := opts.params.normalize defaultPrec
        let rawSplit : Rat := pNorm.xs.jointMinEntropyBits pNorm.n defaultPrec
        let splitBits : Rat := if rawSplit ≤ 0 then 1 / 1000000 else rawSplit
        let okBB := checkBlockBinaryFreeHints opts.params opts.model bits false false maxBeta 120 defaultPrec
        let okU := PrimalUSVP.certifyLowerBound opts.params opts.model bits maxBeta && okBB
        let okD := Dual.certifyDualLowerBound opts.params opts.model bits maxBeta && okBB
        let okB := CodedBKW.certifyLowerBound opts.params bits splitBits && okBB
        IO.println s!"Multi-Attack Certified Check ({opts.model.name}, β ∈ [40, {maxBeta}], ≥ 2^{Interval.formatRat bits 2}):"
        if !okBB then IO.println "  Free Hints  : FAIL (.blockBinary reduced instance below target)"
        IO.println s!"  Primal uSVP : {if okU then "PASS" else "FAIL"}"
        IO.println s!"  Classic Dual: {if okD then "PASS" else "FAIL"}"
        IO.println s!"  Unbounded BKW: {if okB then "PASS" else "FAIL"}"
        if okBB && okU && okD && okB then
          IO.println "  Status      : CERTIFIED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitCoreCertificate opts.params opts.model bits maxBeta splitBits
            IO.FS.writeFile path src
            IO.println s!"  Certificate : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status      : REJECTED"
          return 2
  | "certify" :: rest =>
    match parseFlags rest {} with
    | .error e => IO.eprintln s!"Error: {e}"; return 1
    | .ok opts =>
      match opts.targetBits with
      | none => IO.eprintln "Error: certify requires --bits <target>"; return 1
      | some bits =>
        if opts.unboundedCert then
          let certPrec : Nat := 16
          let okBB := match opts.params.blockBinaryCertParams with
            | none => true
            | some pBB =>
              PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded pBB opts.model bits true 16 certPrec ||
              PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded pBB opts.model bits false 16 certPrec
          let fastModel := decide (0 < opts.model.linearSlopeLower) && opts.model.progCGuard certPrec
          let okUnbD :=
            if fastModel then PrimalUSVP.certifyLowerBoundTrulyUnbounded opts.params opts.model bits true 16 certPrec
            else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits true 16 certPrec
          let ok := okBB && (okUnbD ||
            (if fastModel then PrimalUSVP.certifyLowerBoundTrulyUnbounded opts.params opts.model bits false 16 certPrec
             else PrimalUSVP.certifyLowerBoundAllModelsTrulyUnbounded opts.params opts.model bits false 16 certPrec))
          let usvp := PrimalUSVP.estimate opts.params opts.model none
          IO.println s!"UNBOUNDED uSVP Certified Check ({opts.model.name}, ∀ β ≥ 2{if okUnbD then ", ∀ d" else ""}):"
          IO.println s!"  Target       : ≥ 2^{Interval.formatRat bits 2}"
          IO.println s!"  Certified LB : ≥ 2^{Interval.formatRat usvp.lowerBoundLog2 2}"
          IO.println s!"  Witness      : {EstimateReport.formatSummary (summarizeUSVP usvp)}"
          if !okBB then IO.println "  Free Hints   : FAIL (.blockBinary reduced instance below target)"
          if ok then
            IO.println "  Status       : CERTIFIED UNBOUNDED (PASS)"
            match opts.emitCertPath with
            | some path =>
              let src := Certificate.emitUSVPUnboundedCertificate opts.params opts.model bits 16 certPrec okUnbD
              IO.FS.writeFile path src
              IO.println s!"  Certificate  : wrote {path}"
            | none => pure ()
            return 0
          else
            IO.println "  Status       : REJECTED (certified lower bound below target)"
            return 2
        let maxBeta := opts.maxBeta.getD maxBetaGlobal
        let okBB := match opts.params.blockBinaryCertParams with
          | none => true
          | some pBB => PrimalUSVP.certifyLowerBound pBB opts.model bits maxBeta
        let ok := okBB && PrimalUSVP.certifyLowerBound opts.params opts.model bits maxBeta
        let usvp := PrimalUSVP.estimate opts.params opts.model (some maxBeta)
        IO.println s!"uSVP Certified Check ({opts.model.name}, β ∈ [40, {maxBeta}]):"
        IO.println s!"  Target       : ≥ 2^{Interval.formatRat bits 2}"
        IO.println s!"  Certified LB : ≥ 2^{Interval.formatRat usvp.lowerBoundLog2 2}"
        IO.println s!"  Witness      : {EstimateReport.formatSummary (summarizeUSVP usvp)}"
        if !okBB then IO.println "  Free Hints   : FAIL (.blockBinary reduced instance below target)"
        if ok then
          IO.println "  Status       : CERTIFIED (PASS)"
          match opts.emitCertPath with
          | some path =>
            let src := Certificate.emitUSVPCertificate opts.params opts.model bits maxBeta
            IO.FS.writeFile path src
            IO.println s!"  Certificate  : wrote {path}"
          | none => pure ()
          return 0
        else
          IO.println "  Status       : REJECTED (certified lower bound below target)"
          return 2
  | cmd :: _ =>
    IO.eprintln s!"Unknown command '{cmd}'. Run with --help."
    return 1

end FormalLWEestimator

def main (args : List String) : IO UInt32 :=
  FormalLWEestimator.runCLI args
