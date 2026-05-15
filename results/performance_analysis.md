# SecureShield Performance Analysis

## Symmetric Benchmark

|operation|seconds|throughput_kib_s|peak_kib|input_size|output_size|expansion_ratio|
|---|---|---|---|---|---|---|
|Blowfish-CBC encrypt|1.382094|92.61|265.87|131072|131080|1.000|
|Blowfish-CBC decrypt|1.308980|97.79|393.83|131080|131072|1.000|
|ChaCha20 encrypt|2.422947|52.83|388.11|131072|131072|1.000|
|ChaCha20 decrypt|2.372421|53.95|388.41|131072|131072|1.000|

## Asymmetric Benchmark

|operation|seconds|peak_kib|input_size|output_size|expansion_ratio|
|---|---|---|---|---|---|
|ElGamal key generation|0.654211|1.23|0|0|0.000|
|ElGamal encrypt int|0.000636|0.43|8|81|10.125|
|ElGamal decrypt int|0.000565|2.22|81|8|0.099|
|ElGamal sign|0.000635|2.47|32|81|2.531|
|ElGamal verify|0.000775|0.46|81|1|0.012|

## Pqc Benchmark

|operation|seconds|peak_kib|input_size|output_size|expansion_ratio|
|---|---|---|---|---|---|
|Toy NTRU key generation|0.000091|1.00|0|0|0.000|
|Toy NTRU authentication|0.000080|1.07|11|176|16.000|
|ElGamal signature baseline|0.000717|2.66|24|81|3.375|
|ElGamal verification baseline|0.000805|0.46|81|1|0.012|