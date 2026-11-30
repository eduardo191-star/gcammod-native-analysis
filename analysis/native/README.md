# Analisis de librerias nativas

Generado por `.github/workflows/native-analysis.yml`.

Origen: `eduardo191-star/gcammod-komodo-lagos-patcher`, run 46368819439,
commit `0c4777e0c165fe1c11fffc40213dcdd44289a0e2`.

El ISA de referencia es el del moto g06 (MT6768): aarch64,
ARMv8.2-A (Cortex-A75 + Cortex-A55), API 35, sin SVE, SVE2, i8mm,
bf16, sha3, sm4 ni PAC.

## Ficheros

| fichero | contenido |
|---|---|
| `summary.tsv` | tamano, instrucciones y lineas desensambladas |
| `features.tsv` | extensiones de CPU usadas y si el movil las tiene |
| `needed.tsv` | dependencias DT_NEEDED de cada libreria |
| `problems.txt` | fallos encontrados |
| `asm/*.asm` | desensamblado de las librerias de hasta 8 MB |
