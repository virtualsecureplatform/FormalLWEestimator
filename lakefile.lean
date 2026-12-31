import Lake

open Lake DSL

package FormalLWEestimator where
  leanOptions := #[
    ⟨`autoImplicit, false⟩,
    ⟨`relaxedAutoImplicit, false⟩,
    ⟨`pp.unicode.fun, true⟩,
    ⟨`warningAsError, true⟩
  ]

require FormalProof4FHE from "FormalProof4FHE"

@[default_target]
lean_exe «lwe-estimate» where
  root := `FormalLWEestimator.Main
