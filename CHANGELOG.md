# Changelog

## [0.8.0](https://github.com/PopovVA/security_doctor/compare/v0.7.0...v0.8.0) (2026-12-17)


### Features

* add SD011 for env files bundled as Flutter assets ([#45](https://github.com/PopovVA/security_doctor/issues/45)) ([2877088](https://github.com/PopovVA/security_doctor/commit/28770881c53912e01450b0b8bf6791aa9398aa7f))

## [0.7.0](https://github.com/PopovVA/security_doctor/compare/v0.6.0...v0.7.0) (2026-09-24)


### Features

* ship a GitHub Action that feeds Code Scanning ([#42](https://github.com/PopovVA/security_doctor/issues/42)) ([52e71f5](https://github.com/PopovVA/security_doctor/commit/52e71f5fda7ad3f9da6d22e9b82e2859494783d4))


### Bug Fixes

* declare pub.dev topics so the package is discoverable ([#40](https://github.com/PopovVA/security_doctor/issues/40)) ([7fe9578](https://github.com/PopovVA/security_doctor/commit/7fe95787de1c4d814f845517c8cc3ec39fea9a28))

## [0.6.0](https://github.com/PopovVA/security_doctor/compare/v0.5.1...v0.6.0) (2026-07-17)


### Features

* **sd001:** detect secrets in map entries, parameter defaults and named arguments ([#36](https://github.com/PopovVA/security_doctor/issues/36)) ([6658f0a](https://github.com/PopovVA/security_doctor/commit/6658f0abd710dbbba468e643347d5ad6e6e7c409)), closes [#33](https://github.com/PopovVA/security_doctor/issues/33)


### Bug Fixes

* **rules:** locate() skips matches inside XML comments ([#35](https://github.com/PopovVA/security_doctor/issues/35)) ([a429cac](https://github.com/PopovVA/security_doctor/commit/a429cac1275a83b8a638bea3bf9ac36206956309)), closes [#32](https://github.com/PopovVA/security_doctor/issues/32)


### Performance Improvements

* **engine:** skip ignored directories before descending into them ([#34](https://github.com/PopovVA/security_doctor/issues/34)) ([2911ae9](https://github.com/PopovVA/security_doctor/commit/2911ae9f814aca96a9d527514bf8bffb5f0211b0)), closes [#31](https://github.com/PopovVA/security_doctor/issues/31)

## [0.5.1](https://github.com/PopovVA/security_doctor/compare/v0.5.0...v0.5.1) (2026-07-11)


### Bug Fixes

* correct article in SD001 findings for vowel-sound key names ([#29](https://github.com/PopovVA/security_doctor/issues/29)) ([da14753](https://github.com/PopovVA/security_doctor/commit/da1475378fd54eb3c74ab8ae73badd61e0ba53d3))

## [0.5.0](https://github.com/PopovVA/security_doctor/compare/v0.4.0...v0.5.0) (2026-07-10)


### Features

* 16 more known credential formats in SD001 ([#25](https://github.com/PopovVA/security_doctor/issues/25)) ([1a8c3c9](https://github.com/PopovVA/security_doctor/commit/1a8c3c9d7a7e75039a5da3c87741bc28bdf2db10))
* widen the analyzer floor to 8.0.0 ([#27](https://github.com/PopovVA/security_doctor/issues/27)) ([9454a9e](https://github.com/PopovVA/security_doctor/commit/9454a9e97f7588b473ab15596a55e312231526c9))

## [0.4.0](https://github.com/PopovVA/security_doctor/compare/v0.3.0...v0.4.0) (2026-07-10)


### Features

* inline suppression comments and smarter string literal analysis ([#24](https://github.com/PopovVA/security_doctor/issues/24)) ([98097c7](https://github.com/PopovVA/security_doctor/commit/98097c70c834f0c607919a8024b42e58262e9e37))
* rules SD009 (release build shrinking) and SD010 (get-task-allow) ([#23](https://github.com/PopovVA/security_doctor/issues/23)) ([bdf69e9](https://github.com/PopovVA/security_doctor/commit/bdf69e93368d57cc457cf61bee743c092060638b))
* support analyzer 13 and 14 ([#21](https://github.com/PopovVA/security_doctor/issues/21)) ([0351f41](https://github.com/PopovVA/security_doctor/commit/0351f415709a7a789134e58202413ab6f82f98c1))

## [0.3.0](https://github.com/PopovVA/security_doctor/compare/v0.2.0...v0.3.0) (2026-07-10)


### Features

* PCI DSS and ISO 27001 compliance mapping with --compliance report ([#19](https://github.com/PopovVA/security_doctor/issues/19)) ([fdddf5b](https://github.com/PopovVA/security_doctor/commit/fdddf5b3be9f4622bdcc6bcc271a3c210a075237))

## [0.2.0](https://github.com/PopovVA/security_doctor/compare/v0.1.0...v0.2.0) (2026-07-10)


### Features

* baseline support for adopting on existing projects ([#12](https://github.com/PopovVA/security_doctor/issues/12)) ([c2c3f53](https://github.com/PopovVA/security_doctor/commit/c2c3f538a84a7fc3b612d583b6706645db3c342e))

## 0.1.0 (2026-07-10)


### Features

* rule engine core with console and JSON reports ([#1](https://github.com/PopovVA/security_doctor/issues/1)) ([252b433](https://github.com/PopovVA/security_doctor/commit/252b4330cadf0a057e96df38e547d19b69359dbd))
* rules SD001-SD004 on a lazy Dart AST pass ([#3](https://github.com/PopovVA/security_doctor/issues/3)) ([a538480](https://github.com/PopovVA/security_doctor/commit/a5384807e3d9868d0dcaf24aef688da2941a32ab))
* rules SD005-SD007 on XML-parsed native configs ([#5](https://github.com/PopovVA/security_doctor/issues/5)) ([07b911e](https://github.com/PopovVA/security_doctor/commit/07b911e712975135adcc781f900fead158e76c8b))
* SARIF and Markdown reports, SD008, vulnerable demo app ([#6](https://github.com/PopovVA/security_doctor/issues/6)) ([6bfec11](https://github.com/PopovVA/security_doctor/commit/6bfec118e6c1a331e7d42bc989117d8c248547d6))
* project scaffolding: CLI skeleton, CI and release automation ([caf6f94](https://github.com/PopovVA/security_doctor/commit/caf6f94189232bbfaa6a821d38659d30698a1bdc))
