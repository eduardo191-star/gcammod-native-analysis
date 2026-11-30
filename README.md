# gcammod-native-analysis

Análisis de las librerías nativas (`.so`) del APK de GCam construido para el
**moto g06** (`lagos`, MediaTek MT6768), comprobadas contra el ISA real del
dispositivo.

## Qué contesta

- ¿Todas las `.so` son aarch64?
- ¿Alguna usa una extensión de CPU que el Cortex-A75/A55 no tiene
  (SVE, SVE2, i8mm, bf16, SHA3, SM4, PAC)?
- ¿Hay instrucciones que no se decodifican, señal de build roto o de una
  extensión ausente?
- ¿Qué librerías de sistema necesita cada `.so` y las provee Android 15?

## ISA de referencia

```
aarch64, ARMv8.2-A (Cortex-A75 + Cortex-A55), API 35
fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp
cpuid asimdrdm lrcpc dcpop asimddp
```

No tiene: `sve sve2 sha3 sha512 sm4 bf16 i8mm ssbs paca pacg`.

## Cómo funciona

`.github/workflows/native-analysis.yml`:

1. descarga el último APK con éxito del repo
   `gcammod-komodo-lagos-patcher` (run de `patch-camera.yml`);
2. extrae **todas** las `lib/<abi>/*.so` que traiga el APK;
3. ejecuta `tools/analyze_native.py` sobre cada ABI presente;
4. sube el resultado como artefacto y hace commit en `analysis/native/`.

No analiza solo `arm64-v8a`: si el APK trae más ABIs, se tratan todas.

## Ejecutarlo a mano

```bash
python3 -m pip install capstone==5.0.7
python3 tools/analyze_native.py --libs /ruta/a/lib/arm64-v8a --out report
```

## Salida

| fichero | contenido |
|---|---|
| `summary.tsv` | tamaño, instrucciones, líneas desensambladas por librería |
| `features.tsv` | extensiones de CPU usadas y si el móvil las tiene |
| `needed.tsv` | dependencias `DT_NEEDED` |
| `problems.txt` | `sin problemas` o la lista de fallos |
| `asm/*.asm` | desensamblado de las librerías de hasta 8 MB |

## Límite conocido

El APK pesa ~1,9 GB y no cabe en un repositorio, así que se descarga desde el
repo del patcher. Si ese repo cambia de nombre hay que actualizar
`env.SOURCE_REPO` en el workflow.

Las librerías grandes (`libgcastartup.so`, 203 MB) se analizan en el runner pero
no se versiona su desensamblado completo: entra en el artefacto solo hasta el
límite de tamaño. Las instrucciones se cuentan todas igual.
