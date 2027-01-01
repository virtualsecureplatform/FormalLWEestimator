import Lake

open Lake DSL

package FormalLWEestimator where
  leanOptions := #[
    ⟨`autoImplicit, false⟩,
    ⟨`relaxedAutoImplicit, false⟩,
    ⟨`pp.unicode.fun, true⟩,
    ⟨`warningAsError, true⟩
  ]

require mathlib from git
  "https://github.com/leanprover-community/mathlib4" @ "v4.36.0"

lean_lib FormalLWEestimator

lean_lib FormalLWEestimatorTest

@[default_target]
lean_exe «lwe-estimate» where
  root := `FormalLWEestimator.Main
