# Changelog

## [1.1.0](https://github.com/maziazi-labs/raksa/compare/v1.0.0...v1.1.0) (2026-12-31)


### Features

* **api:** mode B surge hardening (70/30 daily split, pre-baked snapshots, secret 422 guard) ([#293](https://github.com/maziazi-labs/raksa/issues/293)) ([b24cc73](https://github.com/maziazi-labs/raksa/commit/b24cc735d6b4d5c4ffb0404aa6db5080558547c8))
* **api:** serve read-only docs backed by the gitbook branch ([#313](https://github.com/maziazi-labs/raksa/issues/313)) ([c1c1d6a](https://github.com/maziazi-labs/raksa/commit/c1c1d6ac5126f3121cd9bae09bbc27e99ba3e007))
* **cli:** add --example flag for zero-clone uvx raksa check trial ([#290](https://github.com/maziazi-labs/raksa/issues/290)) ([dca2cf9](https://github.com/maziazi-labs/raksa/commit/dca2cf9c608be47268267dc28993589647370d40))
* **core:** add the verification exchanges to the transcripts ([#312](https://github.com/maziazi-labs/raksa/issues/312)) ([fa21271](https://github.com/maziazi-labs/raksa/commit/fa21271e72d1155e20220a730adf1d95e3b4ea6c))
* **web:** add practice guides for the CLI, MCP and GitHub Action ([#317](https://github.com/maziazi-labs/raksa/issues/317)) ([6da87c9](https://github.com/maziazi-labs/raksa/commit/6da87c9982ad5e799a977b7024e2c376b404d871))
* **web:** add useVersion hook for install tags ([#314](https://github.com/maziazi-labs/raksa/issues/314)) ([5fd3849](https://github.com/maziazi-labs/raksa/commit/5fd38490d523282be19627063572ccf7a7346639))
* **web:** dark design foundation, tokens, cloth and app shell ([#309](https://github.com/maziazi-labs/raksa/issues/309)) ([c0a0405](https://github.com/maziazi-labs/raksa/commit/c0a0405dbce1377c13d74aa95238fc85ec0c578c))
* **web:** docs pages rendered from Markdown ([#319](https://github.com/maziazi-labs/raksa/issues/319)) ([5dd4c23](https://github.com/maziazi-labs/raksa/commit/5dd4c2390dc16ba785efe98e4d7e8b4419d4b377))
* **web:** home page that explains why Raksa exists ([#316](https://github.com/maziazi-labs/raksa/issues/316)) ([5c1ff58](https://github.com/maziazi-labs/raksa/commit/5c1ff5883ac986720f431aa6c179c2b75a8610d7))
* **web:** playground input panel, start and running states ([#318](https://github.com/maziazi-labs/raksa/issues/318)) ([3cfa0cc](https://github.com/maziazi-labs/raksa/commit/3cfa0cc973b4ca0a4a9643b8f9d739f66b7429e9))
* **web:** playground notices, CLI card and design cleanup ([#324](https://github.com/maziazi-labs/raksa/issues/324)) ([6ee5ce7](https://github.com/maziazi-labs/raksa/commit/6ee5ce71adca5faaf70e6a3e13c1aead35a77989))
* **web:** scan result with cloth verdict, HTTP proof, patch and trace ([#322](https://github.com/maziazi-labs/raksa/issues/322)) ([ca32ff6](https://github.com/maziazi-labs/raksa/commit/ca32ff616b5392631e2b7374c4333c05ea90a899))


### Bug Fixes

* **agents:** honor Retry-After 429 backoff and log safe LLM failure class ([#289](https://github.com/maziazi-labs/raksa/issues/289)) ([efed7a1](https://github.com/maziazi-labs/raksa/commit/efed7a145c6c93c7bb30b8e8da89c2c2d4273b9a))
* **api:** keep the original live scan unlabeled after a replay ([#315](https://github.com/maziazi-labs/raksa/issues/315)) ([7f80c4d](https://github.com/maziazi-labs/raksa/commit/7f80c4d8e88a404cbfe5bc9ab024c90126d8cd07))
* **api:** serve recorded scans instead of invented replay results ([#310](https://github.com/maziazi-labs/raksa/issues/310)) ([93ca925](https://github.com/maziazi-labs/raksa/commit/93ca9252a21f0e09f668c33ca92e8045cc64fd53))
* **ci:** support fork-PR Flow 1 fallback and honest Amber badge in raksa.yml ([#291](https://github.com/maziazi-labs/raksa/issues/291)) ([a317406](https://github.com/maziazi-labs/raksa/commit/a317406e5d3d9b66a20ec99a70c10344e3e3f257))
* **cli:** include fastapi in the gate extra ([#321](https://github.com/maziazi-labs/raksa/issues/321)) ([2c89a5b](https://github.com/maziazi-labs/raksa/commit/2c89a5b8c8cb44c0b1e0d1879c94f2d3870dc027))
* **docker:** copy fixtures before building wheel in python stage ([#323](https://github.com/maziazi-labs/raksa/issues/323)) ([c736424](https://github.com/maziazi-labs/raksa/commit/c73642494aaae6c0ac73ec48f073cf2120ce877c))
* **web:** show the latest daytona benchmark on the home page ([#327](https://github.com/maziazi-labs/raksa/issues/327)) ([93dd2b6](https://github.com/maziazi-labs/raksa/commit/93dd2b6df3c8accfeb333288b7da9280c6e22e27))


### Documentation

* **api:** update Mode B budget split, pre-baked replay and secret guard docs ([#304](https://github.com/maziazi-labs/raksa/issues/304)) ([7b076ad](https://github.com/maziazi-labs/raksa/commit/7b076ad138e13b4c59ee54895c029c0383072640))
* **bench:** record 70+70 Docker and Daytona [#264](https://github.com/maziazi-labs/raksa/issues/264) results ([#325](https://github.com/maziazi-labs/raksa/issues/325)) ([d83d44f](https://github.com/maziazi-labs/raksa/commit/d83d44f53efd3ddc8df94b84b55bceef402fe422))
* **readme:** restructure landing page with hero badges and clearer flow ([#329](https://github.com/maziazi-labs/raksa/issues/329)) ([9976719](https://github.com/maziazi-labs/raksa/commit/99767192deb09e7025b8300514e73a4ffa210300))
* **readme:** update the live benchmark to the 280-run results ([#326](https://github.com/maziazi-labs/raksa/issues/326)) ([f83622b](https://github.com/maziazi-labs/raksa/commit/f83622bb88eb6319bfa6c7353a1100ee781537ea))
* **security:** update P7 threat-model row for fork-PR Flow 1 fallback ([#308](https://github.com/maziazi-labs/raksa/issues/308)) ([4381bdd](https://github.com/maziazi-labs/raksa/commit/4381bddb57782ed63e7a3d8ca6993dce05ed2aa5))

## [1.0.0](https://github.com/maziazi-labs/raksa/compare/v0.9.4...v1.0.0) (2026-12-31)


### Miscellaneous Chores

* release 1.0.0 ([#286](https://github.com/maziazi-labs/raksa/issues/286)) ([a4a554a](https://github.com/maziazi-labs/raksa/commit/a4a554a7470425a9e840219bdea8c229e4800c82))

## [0.9.4](https://github.com/maziazi-labs/raksa/compare/v0.9.3...v0.9.4) (2026-12-31)


### Documentation

* **public:** replace Cloudflare Containers demo docs with Azure Container Apps ([#280](https://github.com/maziazi-labs/raksa/issues/280)) ([13cfdde](https://github.com/maziazi-labs/raksa/commit/13cfddec96c6fd9364059500e82281fe48ce8d01))
* **readme:** add 30-Second Judge Quick Start and What We Measured table at top of README.md ([#283](https://github.com/maziazi-labs/raksa/issues/283)) ([58908ad](https://github.com/maziazi-labs/raksa/commit/58908adb3cffbf92f6aaafbd80ae42b8bd4e486c))

## [0.9.3](https://github.com/maziazi-labs/raksa/compare/v0.9.2...v0.9.3) (2026-12-31)


### Bug Fixes

* **api:** cache only clean verdicts in ReplayScanService ([#276](https://github.com/maziazi-labs/raksa/issues/276)) ([47f8aa9](https://github.com/maziazi-labs/raksa/commit/47f8aa9f6a464b83dd94215aa5fc70fefe49fcb8))
* **core:** eliminate double-slicing in ScanBudget patch window ([#278](https://github.com/maziazi-labs/raksa/issues/278)) ([a747e2e](https://github.com/maziazi-labs/raksa/commit/a747e2e10fa847602d1dee023d22bfcd21c9979b))
* **sandbox:** retry once on transient pre-start DaytonaCallError ([#277](https://github.com/maziazi-labs/raksa/issues/277)) ([01a61b9](https://github.com/maziazi-labs/raksa/commit/01a61b981c907bc299e1d08c0cf8370a4cfd79b1))

## [0.9.2](https://github.com/maziazi-labs/raksa/compare/v0.9.1...v0.9.2) (2026-12-30)


### Bug Fixes

* **api:** preserve ephemeral ledger dir in without_docker_runner ([#257](https://github.com/maziazi-labs/raksa/issues/257)) ([b3f4e1e](https://github.com/maziazi-labs/raksa/commit/b3f4e1ebeead5bb414a440d79bdd0bfd33f7a5d1))
* **api:** serve the fixture picker and report export from the app ([#236](https://github.com/maziazi-labs/raksa/issues/236)) ([9743284](https://github.com/maziazi-labs/raksa/commit/97432841b82ac7210b8ea9743fe092f8bb2a52aa))
* **core:** find the fixtures directory in the installed image ([#235](https://github.com/maziazi-labs/raksa/issues/235)) ([f073948](https://github.com/maziazi-labs/raksa/commit/f073948994c8ecdf70dd78b55c511acae21cf1fe))

## [0.9.1](https://github.com/maziazi-labs/raksa/compare/v0.9.0...v0.9.1) (2026-12-30)


### Bug Fixes

* **api:** use a writable temporary directory when RAKSA_LEDGER_EPHEMERAL is true ([#253](https://github.com/maziazi-labs/raksa/issues/253)) ([81e69c5](https://github.com/maziazi-labs/raksa/commit/81e69c536774465654dc6e165d9acc49bb550d4e))


### Documentation

* turn the readme into the landing page ([#232](https://github.com/maziazi-labs/raksa/issues/232)) ([c638e66](https://github.com/maziazi-labs/raksa/commit/c638e66803ce0e0eeb099b22274fa3211773eb46))

## [0.9.0](https://github.com/maziazi-labs/raksa/compare/v0.8.0...v0.9.0) (2026-12-30)


### Features

* **core:** plant the sqlite canary in a row named by raksa.yaml ([#243](https://github.com/maziazi-labs/raksa/issues/243)) ([28edd00](https://github.com/maziazi-labs/raksa/commit/28edd00195a47ab166866e6130dbc626f48fe37d))


### Bug Fixes

* **core:** keep the sandbox boot failure reason in the gate report ([#246](https://github.com/maziazi-labs/raksa/issues/246)) ([acc3677](https://github.com/maziazi-labs/raksa/commit/acc36771ccd55b8de1f4a2709d1cac5bf9f5f461))
* **recon:** skip non-Python files when extracting routes ([#244](https://github.com/maziazi-labs/raksa/issues/244)) ([532b731](https://github.com/maziazi-labs/raksa/commit/532b73100012bf438bd5fe69d40d0d0a6ab778c0))
* **sandbox:** run the target from a writable copy of its source ([#250](https://github.com/maziazi-labs/raksa/issues/250)) ([d350e96](https://github.com/maziazi-labs/raksa/commit/d350e96c6335f7bb477745470436c989c0b044ab))


### Documentation

* **architecture:** align the degraded reason table with the boot failure detail ([#248](https://github.com/maziazi-labs/raksa/issues/248)) ([5e40e75](https://github.com/maziazi-labs/raksa/commit/5e40e753afea94297f4e95930e5d0ee70cf8bc66))
* **bench:** note the writable-copy fix in the vibe-playground section ([#251](https://github.com/maziazi-labs/raksa/issues/251)) ([ac6b982](https://github.com/maziazi-labs/raksa/commit/ac6b9820ccae6761f3c64a475a1ce304267788c4))

## [0.8.0](https://github.com/maziazi-labs/raksa/compare/v0.7.1...v0.8.0) (2026-12-29)


### Features

* **agents:** plan a second attack round from the observed responses ([#230](https://github.com/maziazi-labs/raksa/issues/230)) ([62e3a09](https://github.com/maziazi-labs/raksa/commit/62e3a09b23de71a72e569c9b477a6e1bef60faca))
* **oracles:** reject patches that filter on the value shape ([#215](https://github.com/maziazi-labs/raksa/issues/215)) ([398f786](https://github.com/maziazi-labs/raksa/commit/398f786f1dbb80b5e1936d1688d9156c36fa30dd))
* **web:** make a scan understandable to a first-time visitor ([#216](https://github.com/maziazi-labs/raksa/issues/216)) ([1d2714e](https://github.com/maziazi-labs/raksa/commit/1d2714ea7f821ee4ba56b9951209ed01120a3554))


### Bug Fixes

* **agents:** tell the patch agent to reject bad input with a 4xx ([#212](https://github.com/maziazi-labs/raksa/issues/212)) ([5f5eee9](https://github.com/maziazi-labs/raksa/commit/5f5eee9813bacdd06ce8feef99ef5c36ba08dab9))
* **api:** meter rejected scan payloads ([#227](https://github.com/maziazi-labs/raksa/issues/227)) ([b250373](https://github.com/maziazi-labs/raksa/commit/b250373ad765186f873683e7bd402146e1b7f9a4))
* **api:** restrict trusted proxy CIDRs for rate limiting ([#226](https://github.com/maziazi-labs/raksa/issues/226)) ([552ad14](https://github.com/maziazi-labs/raksa/commit/552ad145c283104a1be0f86cb3e35ca07b090cc0))
* **api:** unwrap ipv4-mapped ipv6 before rate-limit bucketing ([#231](https://github.com/maziazi-labs/raksa/issues/231)) ([e549af9](https://github.com/maziazi-labs/raksa/commit/e549af9d1f440a67a4b36644999e25735c8c7450))
* **cli:** sanitize terminal escapes in check output ([#228](https://github.com/maziazi-labs/raksa/issues/228)) ([f5fc749](https://github.com/maziazi-labs/raksa/commit/f5fc7491640dddbb337b8bbec9bca7e0d1ec6db1))
* **core:** enable logging redaction in production entrypoints ([#224](https://github.com/maziazi-labs/raksa/issues/224)) ([42c8a98](https://github.com/maziazi-labs/raksa/commit/42c8a982feb771428ab9bc92106e16e0bcd69118))
* **core:** give the attack stage enough time for a model call ([#214](https://github.com/maziazi-labs/raksa/issues/214)) ([c4607fb](https://github.com/maziazi-labs/raksa/commit/c4607fb81bb2376ab935a44c4b85d3dbb65fd8ff))
* **deps:** read resolved manifest path after containment check ([#220](https://github.com/maziazi-labs/raksa/issues/220)) ([d9b665f](https://github.com/maziazi-labs/raksa/commit/d9b665f8c1cd92511d3f93103c9c56ef8879d46d))
* **sandbox:** harden the docker daemon-sees probe run ([#222](https://github.com/maziazi-labs/raksa/issues/222)) ([d5d7581](https://github.com/maziazi-labs/raksa/commit/d5d75816d5d453b2219176a185d6a1de8c67ba22))
* **sandbox:** redact boot logs before truncating ([#225](https://github.com/maziazi-labs/raksa/issues/225)) ([e38f911](https://github.com/maziazi-labs/raksa/commit/e38f9113d60db1352772b45835077208e0a82bb6))
* **sandbox:** remove target write access to the Daytona home dir ([#217](https://github.com/maziazi-labs/raksa/issues/217)) ([b27a37b](https://github.com/maziazi-labs/raksa/commit/b27a37b32407a6db4509a02dd42528b80c2a7eb8))
* **web:** show added lines apart from removed lines in the diff ([#213](https://github.com/maziazi-labs/raksa/issues/213)) ([5bd9ec1](https://github.com/maziazi-labs/raksa/commit/5bd9ec17a74e41de72bfb1227985451233384054))


### Performance Improvements

* **cli:** import recon modules lazily in raksa check ([#223](https://github.com/maziazi-labs/raksa/issues/223)) ([cd6dd2c](https://github.com/maziazi-labs/raksa/commit/cd6dd2cc16796df0c48b80ec30ed6ddff3c014ef))


### Documentation

* **public:** add the architecture page ([#229](https://github.com/maziazi-labs/raksa/issues/229)) ([29d18ca](https://github.com/maziazi-labs/raksa/commit/29d18ca456797a14664516f6a24da46c2187051e))

## [0.7.1](https://github.com/maziazi-labs/raksa/compare/v0.7.0...v0.7.1) (2026-12-26)


### Bug Fixes

* **sandbox:** run the docker probe under its own uid ([#162](https://github.com/maziazi-labs/raksa/issues/162)) ([f79fa4f](https://github.com/maziazi-labs/raksa/commit/f79fa4f79e6b25e4e4603b83c63db768ee46e60a))


### Documentation

* **bench:** publish the live full-pipeline measurement ([#197](https://github.com/maziazi-labs/raksa/issues/197)) ([5e5e523](https://github.com/maziazi-labs/raksa/commit/5e5e52356ef018c5f40f8a096724fe1e5c6928b3))
* **bench:** record per-stage latency and confirm the gate target ([#199](https://github.com/maziazi-labs/raksa/issues/199)) ([27444d8](https://github.com/maziazi-labs/raksa/commit/27444d8723fb65298ec3961a0697b256813a51ec))
* write the threat model ([#195](https://github.com/maziazi-labs/raksa/issues/195)) ([ffced91](https://github.com/maziazi-labs/raksa/commit/ffced911331bb68e3b7127e4218cdcba47552da5))

## [0.7.0](https://github.com/maziazi-labs/raksa/compare/v0.6.0...v0.7.0) (2026-12-26)


### Features

* **api:** download the gate report ([#176](https://github.com/maziazi-labs/raksa/issues/176)) ([3638714](https://github.com/maziazi-labs/raksa/commit/3638714261d5bf0f2028947188aaec573dc085a9))
* **api:** list the built-in fixtures ([#160](https://github.com/maziazi-labs/raksa/issues/160)) ([7cebb18](https://github.com/maziazi-labs/raksa/commit/7cebb18d8aad570aef4e3304e749a25c43fcc9d2))
* **api:** protect the public demo from abuse ([#178](https://github.com/maziazi-labs/raksa/issues/178)) ([0de8660](https://github.com/maziazi-labs/raksa/commit/0de8660d589ae3462e8c69bd2fced26af5971d0a))
* **api:** start scans and report their progress ([#170](https://github.com/maziazi-labs/raksa/issues/170)) ([83ee50d](https://github.com/maziazi-labs/raksa/commit/83ee50dc722d85c40d2c5170df3b6d92aeac13d3))
* **web:** add a typed api client and scan polling ([#177](https://github.com/maziazi-labs/raksa/issues/177)) ([89ae86e](https://github.com/maziazi-labs/raksa/commit/89ae86e595dc318075a4d7e7480c1ae152dc2cc5))
* **web:** build the live trace panel ([#182](https://github.com/maziazi-labs/raksa/issues/182)) ([2f4bdea](https://github.com/maziazi-labs/raksa/commit/2f4bdeaf581fe5af37cf2c394f4ac423fc85bec1))
* **web:** build the target panel ([#180](https://github.com/maziazi-labs/raksa/issues/180)) ([2e6b65f](https://github.com/maziazi-labs/raksa/commit/2e6b65f681cad8950181d2694edd51b08eeab5a7))
* **web:** build the verdict panel ([#181](https://github.com/maziazi-labs/raksa/issues/181)) ([dca899e](https://github.com/maziazi-labs/raksa/commit/dca899e582a1d904daad11dcfba7cf92ac7eae26))
* **web:** make the dashboard accessible and responsive ([#184](https://github.com/maziazi-labs/raksa/issues/184)) ([d4d64ca](https://github.com/maziazi-labs/raksa/commit/d4d64cae7d99cc7319a5f67d07ded1c3da01c271))


### Bug Fixes

* **ci:** import sandbox helpers by package path ([#179](https://github.com/maziazi-labs/raksa/issues/179)) ([00d924b](https://github.com/maziazi-labs/raksa/commit/00d924b05b29cacd64de58b494a9601bbf390dc3))

## [0.6.0](https://github.com/maziazi-labs/raksa/compare/v0.5.0...v0.6.0) (2026-12-25)


### Features

* **cli:** implement raksa gate ([#169](https://github.com/maziazi-labs/raksa/issues/169)) ([ff23585](https://github.com/maziazi-labs/raksa/commit/ff23585301a4d98a2145f9d1265a4d93cf0b32f3))
* **core:** export the gate report as markdown and json ([#149](https://github.com/maziazi-labs/raksa/issues/149)) ([d654e8f](https://github.com/maziazi-labs/raksa/commit/d654e8f81a3958b20aa9f936ac996a5e6225b8d2))
* **ledger:** store runs in an append-only sqlite ledger ([#147](https://github.com/maziazi-labs/raksa/issues/147)) ([7b3424f](https://github.com/maziazi-labs/raksa/commit/7b3424ffe04f8a183ae89b1cc398f9a75d1944c9))
* **ledger:** verify the hash chain ([#168](https://github.com/maziazi-labs/raksa/issues/168)) ([018fc99](https://github.com/maziazi-labs/raksa/commit/018fc997fd37f4e078413d1c0b26ad263df1c20a))

## [0.5.0](https://github.com/maziazi-labs/raksa/compare/v0.4.0...v0.5.0) (2026-12-25)


### Features

* **agents:** propose patches as structured edits ([#158](https://github.com/maziazi-labs/raksa/issues/158)) ([0278a57](https://github.com/maziazi-labs/raksa/commit/0278a57e2bf7dec9bd01597d172f8f8cc5bd5923))
* **core:** apply edits to the original source and build the diff ([#148](https://github.com/maziazi-labs/raksa/issues/148)) ([0790aea](https://github.com/maziazi-labs/raksa/commit/0790aead68b46e455e271fc7b48a9973359ab789))
* **core:** map every failure to an honest degraded result ([#166](https://github.com/maziazi-labs/raksa/issues/166)) ([6a28b9d](https://github.com/maziazi-labs/raksa/commit/6a28b9d99907187f8d454b24a89971674a2eba8c))
* **core:** retry a failed patch with feedback ([#165](https://github.com/maziazi-labs/raksa/issues/165)) ([5a4bca9](https://github.com/maziazi-labs/raksa/commit/5a4bca9facef2c5f80a9f38753067082eb3c06b3)), refs [#58](https://github.com/maziazi-labs/raksa/issues/58)
* **core:** run the five-stage pipeline ([#164](https://github.com/maziazi-labs/raksa/issues/164)) ([ec651e3](https://github.com/maziazi-labs/raksa/commit/ec651e32cff1df1e7623511d8120866ca9c0b8b8)), refs [#57](https://github.com/maziazi-labs/raksa/issues/57)
* **oracles:** check that benign requests still work ([#146](https://github.com/maziazi-labs/raksa/issues/146)) ([eca6622](https://github.com/maziazi-labs/raksa/commit/eca6622115c1f29fa8727bc8ba040af667f21e54))
* **oracles:** reject patches that hide the canary instead of fixing the bug ([#157](https://github.com/maziazi-labs/raksa/issues/157)) ([afd022f](https://github.com/maziazi-labs/raksa/commit/afd022f33600c293d3a693201437b7dae68a4009))
* **oracles:** replay payload variants after the patch ([#159](https://github.com/maziazi-labs/raksa/issues/159)) ([c6392ef](https://github.com/maziazi-labs/raksa/commit/c6392ef40af9c9d5787bf31f481dd4ad6aa3835d)), refs [#55](https://github.com/maziazi-labs/raksa/issues/55)
* **oracles:** verify a patch in a fresh sandbox ([#163](https://github.com/maziazi-labs/raksa/issues/163)) ([47d1a7a](https://github.com/maziazi-labs/raksa/commit/47d1a7a9e1e3a4e59c66b7c302927489cb7d317a))

## [0.4.0](https://github.com/maziazi-labs/raksa/compare/v0.3.0...v0.4.0) (2026-12-25)


### Features

* **agents:** add a structured openai-compatible client ([#116](https://github.com/maziazi-labs/raksa/issues/116)) ([0463608](https://github.com/maziazi-labs/raksa/commit/0463608da568aaf1aefd51bea9ccb3bd908afcf1))
* **agents:** fence untrusted source in prompts ([#143](https://github.com/maziazi-labs/raksa/issues/143)) ([b65eb00](https://github.com/maziazi-labs/raksa/commit/b65eb005b39ea4527780cff871e1f82ef24bbc84))
* **agents:** generate attack plans ([#153](https://github.com/maziazi-labs/raksa/issues/153)) ([95effda](https://github.com/maziazi-labs/raksa/commit/95effda9b7aea01461040c76e07a11b242a51720))
* **core:** detect targets that cannot be seeded ([#136](https://github.com/maziazi-labs/raksa/issues/136)) ([9cecf42](https://github.com/maziazi-labs/raksa/commit/9cecf42b11b312e33b56b7123d6132accd77b391))
* **core:** enforce time, call and error budgets ([#113](https://github.com/maziazi-labs/raksa/issues/113)) ([d0f8463](https://github.com/maziazi-labs/raksa/commit/d0f8463b80f838fdb10e32065fb31340e08d8cdb))
* **core:** name the daytona sandbox in the execution modes ([#145](https://github.com/maziazi-labs/raksa/issues/145)) ([c2916f0](https://github.com/maziazi-labs/raksa/commit/c2916f0faa52bcf9c5ef1856e784106fc754fe47))
* **core:** record redacted http transcripts ([#125](https://github.com/maziazi-labs/raksa/issues/125)) ([2618fd6](https://github.com/maziazi-labs/raksa/commit/2618fd63dc7aee005d87386b78bc11e3c6280c09))
* **core:** redact comments before source reaches an llm ([#112](https://github.com/maziazi-labs/raksa/issues/112)) ([6840662](https://github.com/maziazi-labs/raksa/commit/684066210bc6d5e5f8674c0e565f65efda9b2705))
* **oracles:** confirm an exploit only by a captured canary ([#134](https://github.com/maziazi-labs/raksa/issues/134)) ([93f4b46](https://github.com/maziazi-labs/raksa/commit/93f4b468497d837d129326b978012a8e41576805)), refs [#48](https://github.com/maziazi-labs/raksa/issues/48)
* **oracles:** promote smoke requests that pass before the patch ([#135](https://github.com/maziazi-labs/raksa/issues/135)) ([ee6256a](https://github.com/maziazi-labs/raksa/commit/ee6256a8ae7b1b43129ed61e944548d3ab4c4569))
* **oracles:** validate attack plans before they run ([#123](https://github.com/maziazi-labs/raksa/issues/123)) ([dcc27a8](https://github.com/maziazi-labs/raksa/commit/dcc27a83ea73b70cf9875549eda29d3eab66d082))
* **sandbox:** choose a runner and degrade honestly ([#155](https://github.com/maziazi-labs/raksa/issues/155)) ([17bd409](https://github.com/maziazi-labs/raksa/commit/17bd4092c101b0b9fc7269c1820d10fb80261982))
* **sandbox:** replace the e2b template with a daytona snapshot ([#150](https://github.com/maziazi-labs/raksa/issues/150)) ([9b55d0e](https://github.com/maziazi-labs/raksa/commit/9b55d0e48f22172ab50ef3e6e54c5b7a7f613e6c))
* **sandbox:** run targets in daytona sandboxes ([#151](https://github.com/maziazi-labs/raksa/issues/151)) ([4b50a1f](https://github.com/maziazi-labs/raksa/commit/4b50a1fa53c43b009138edca8bb716934d5a87b8))

## [0.3.0](https://github.com/maziazi-labs/raksa/compare/v0.2.0...v0.3.0) (2026-12-24)


### Features

* **fixtures:** add six benign fixtures that look suspicious ([#138](https://github.com/maziazi-labs/raksa/issues/138)) ([0c89978](https://github.com/maziazi-labs/raksa/commit/0c8997868604e94cc6a154ef6c59e85fc1070ed6))
* **fixtures:** add two command injection fixtures ([#132](https://github.com/maziazi-labs/raksa/issues/132)) ([ece71c2](https://github.com/maziazi-labs/raksa/commit/ece71c28da7d6606b6178fe03cb349b5e351b130))
* **fixtures:** add two cross-tenant IDOR fixtures ([#128](https://github.com/maziazi-labs/raksa/issues/128)) ([c2107d4](https://github.com/maziazi-labs/raksa/commit/c2107d48fd4e53cdd164721ac99adb61145fa96c))
* **fixtures:** add two path traversal fixtures ([#129](https://github.com/maziazi-labs/raksa/issues/129)) ([ae9007d](https://github.com/maziazi-labs/raksa/commit/ae9007d85d205dfa545f2973393c629b0dd3c9d4))
* **fixtures:** add two sql injection fixtures ([#130](https://github.com/maziazi-labs/raksa/issues/130)) ([45c5f05](https://github.com/maziazi-labs/raksa/commit/45c5f059d53d569e98f8d5b85616bb99dac0750c))
* **fixtures:** define the fixture format and its loader ([#111](https://github.com/maziazi-labs/raksa/issues/111)) ([7a4e243](https://github.com/maziazi-labs/raksa/commit/7a4e2433f7035bb966e856e97bfebe36f0b1ebe4))
* **sandbox:** boot any fastapi app behind a health route ([#114](https://github.com/maziazi-labs/raksa/issues/114)) ([175a8d0](https://github.com/maziazi-labs/raksa/commit/175a8d059af0be4a9d4efe9cbe74313f39b74e4d))
* **sandbox:** generate and rotate canary values ([#108](https://github.com/maziazi-labs/raksa/issues/108)) ([83c9a49](https://github.com/maziazi-labs/raksa/commit/83c9a49c00d74079c8fa3704c09ffde0a971539e))
* **sandbox:** run targets in a hardened docker container ([#133](https://github.com/maziazi-labs/raksa/issues/133)) ([7d1dfa6](https://github.com/maziazi-labs/raksa/commit/7d1dfa64c83d8e822bc2bf9919851666856b505a))
* **sandbox:** send requests from inside the sandbox ([5347521](https://github.com/maziazi-labs/raksa/commit/53475211f4af4924cac40eb60e8a26674cbf3a54))
* **sandbox:** send requests from inside the sandbox ([#115](https://github.com/maziazi-labs/raksa/issues/115)) ([5347521](https://github.com/maziazi-labs/raksa/commit/53475211f4af4924cac40eb60e8a26674cbf3a54))

## [0.2.0](https://github.com/maziazi-labs/raksa/compare/v0.1.0...v0.2.0) (2026-12-23)


### Features

* **cli:** implement raksa check ([#122](https://github.com/maziazi-labs/raksa/issues/122)) ([d6aedd1](https://github.com/maziazi-labs/raksa/commit/d6aedd11b3ff2e873d84729f1cf5bd891561cc22))
* **mcp:** serve the read-only scan tools over stdio ([#120](https://github.com/maziazi-labs/raksa/issues/120)) ([507d885](https://github.com/maziazi-labs/raksa/commit/507d885f3bd00ad169db71392e75886569f1b549))
* **recon:** assemble the static scan result ([#118](https://github.com/maziazi-labs/raksa/issues/118)) ([6febbff](https://github.com/maziazi-labs/raksa/commit/6febbfff7f52ad62d9b90d10ef23d4767fa19419))
* **recon:** check packages on pypi with a local cache ([#109](https://github.com/maziazi-labs/raksa/issues/109)) ([9b3945c](https://github.com/maziazi-labs/raksa/commit/9b3945cbeb5d4f2a0856415f37f648c900c19be5))
* **recon:** detect authentication dependencies of each route ([#110](https://github.com/maziazi-labs/raksa/issues/110)) ([9f9145d](https://github.com/maziazi-labs/raksa/commit/9f9145d8c62f6b56959fb2f0389a19eea78f2a00))
* **recon:** explain findings in plain english ([#119](https://github.com/maziazi-labs/raksa/issues/119)) ([55a83a3](https://github.com/maziazi-labs/raksa/commit/55a83a3f25f274cd120e04f2ae9b9e816a491e3d))
* **recon:** extract fastapi routes with the ast ([#102](https://github.com/maziazi-labs/raksa/issues/102)) ([57ec7d0](https://github.com/maziazi-labs/raksa/commit/57ec7d065ceb5b10d4e30e3fbb5f5a2a0bc29365))
* **recon:** find command injection sinks ([#99](https://github.com/maziazi-labs/raksa/issues/99)) ([e5874b5](https://github.com/maziazi-labs/raksa/commit/e5874b5c1903c1fe097d234d8231a522d3c0af07))
* **recon:** find object lookups without an ownership check ([#117](https://github.com/maziazi-labs/raksa/issues/117)) ([62b6501](https://github.com/maziazi-labs/raksa/commit/62b650112dbc1badc9da5da1b38285fa184f80c3))
* **recon:** find path traversal sinks ([#103](https://github.com/maziazi-labs/raksa/issues/103)) ([78bdc53](https://github.com/maziazi-labs/raksa/commit/78bdc5333af8a2d91b4ebe7f66fbbc67cc330a2b))
* **recon:** find sql injection sinks ([#100](https://github.com/maziazi-labs/raksa/issues/100)) ([b8842c3](https://github.com/maziazi-labs/raksa/commit/b8842c33d422279e3f985bcc1d9c2a56fb096615))
* **recon:** parse dependency manifests ([#105](https://github.com/maziazi-labs/raksa/issues/105)) ([c0bd848](https://github.com/maziazi-labs/raksa/commit/c0bd848e24b2b3c551b907bacd48ee6e3ba0ed87))
* **recon:** report imports the sandbox cannot satisfy ([#106](https://github.com/maziazi-labs/raksa/issues/106)) ([9dbebb1](https://github.com/maziazi-labs/raksa/commit/9dbebb1dcf11afc6b91256e0ec0c2ae38ba16d0e))
* **recon:** run bandit and map its findings ([#104](https://github.com/maziazi-labs/raksa/issues/104)) ([7fa82ee](https://github.com/maziazi-labs/raksa/commit/7fa82ee62977210e5b9a6e15843d869d76306fa8))


### Documentation

* **mcp:** document editor setup ([#121](https://github.com/maziazi-labs/raksa/issues/121)) ([8e5d09d](https://github.com/maziazi-labs/raksa/commit/8e5d09db4d1f7b759351bbe3cce991ea6d71f22c))

## 0.1.0 (2026-12-23)


### Features

* **core:** add evidence fields to the scan contract ([#92](https://github.com/maziazi-labs/raksa/issues/92)) ([eb83a8e](https://github.com/maziazi-labs/raksa/commit/eb83a8e59dc5346124158da4d3cd5f93d4035b6c))
* **core:** add structured logging that redacts secrets ([#95](https://github.com/maziazi-labs/raksa/issues/95)) ([617d844](https://github.com/maziazi-labs/raksa/commit/617d844dfe9cec03bf45c7ad08402689cf84bc0d))
* **core:** build a target bundle from a file or a directory ([#96](https://github.com/maziazi-labs/raksa/issues/96)) ([5b1ed88](https://github.com/maziazi-labs/raksa/commit/5b1ed884bf2bdf07e0ccd9bc7168209c2d6b94ad))
* **core:** load configuration from the environment ([#94](https://github.com/maziazi-labs/raksa/issues/94)) ([725ebae](https://github.com/maziazi-labs/raksa/commit/725ebae217f74db50f339d7ccd88e76ef8d5fc89))
* scaffold the raksa monorepo with contracts, ci and release automation ([#90](https://github.com/maziazi-labs/raksa/issues/90)) ([2aa0cde](https://github.com/maziazi-labs/raksa/commit/2aa0cde684aed5afde0cba469749178a291b3c45))


### Documentation

* **core:** decide the canary format and the anti-filter rules ([#93](https://github.com/maziazi-labs/raksa/issues/93)) ([7686c68](https://github.com/maziazi-labs/raksa/commit/7686c6843f5a18b180cc3c1a886bc0aaab47ef6a))
* verify every statistic in sources.md ([#98](https://github.com/maziazi-labs/raksa/issues/98)) ([ddf58c2](https://github.com/maziazi-labs/raksa/commit/ddf58c29981d5a2c6083c13f384dbd037e9bdc63)), refs [#9](https://github.com/maziazi-labs/raksa/issues/9)
