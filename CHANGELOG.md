# Changelog

## [0.3.1](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.3.0...v0.3.1) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([817610a](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/817610a9879027946d47a46fc169484d584072ac))
* require tap 0.10.0 ([2a08bc7](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/2a08bc7127b873b220af83142d827f0986ddd5e1))

## [0.3.0](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.2.0...v0.3.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* needs tap 0.10.0-rc.1 or later and a fresh grid.

### Bug Fixes

* run on tap 0.10 ([4453e46](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/4453e46b7de188a7bcd72a18eec4fa87acd115ce))

## [0.2.0](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.1.4...v0.2.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* raise the fedramp_20x_vdr requirement to 0.6.0 in pyproject
* PAIN-only evaluations and no accepts_evidence, on fedramp_20x_vdr 0.6.0
* drop accepts_evidence and the two flag columns, for fedramp_20x_vdr 0.6.0

### Bug Fixes

* drop accepts_evidence and the two flag columns, for fedramp_20x_vdr 0.6.0 ([9db9c13](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/9db9c13c69f9d1ef3d2dce5fadb104e23f5892cf))
* PAIN-only evaluations and no accepts_evidence, on fedramp_20x_vdr 0.6.0 ([c2e2881](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/c2e28814432479c86f2ece57cbb416c7c5dfc616))
* PAIN-only evaluations and no accepts_evidence, on fedramp_20x_vdr 0.6.0 ([078faad](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/078faad3ac3b4ddad52d8a60e17318df0e9b2b3b))
* pin the CI record to fedramp_20x_vdr v0.6.0 ([d5114de](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/d5114de60e9a99da84d60804d8437aad993c4314))
* raise the fedramp_20x_vdr requirement to 0.6.0 in pyproject ([18f043a](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/18f043a344cc900d18eb2891ba7dbb6e3d3fc5b9))

## [0.1.4](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.1.3...v0.1.4) (2026-12-17)


### Features

* score a CVSS 3.x rating when the vulnerability's own vector is not 3.x ([c1e945f](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/c1e945fe9d0997a8d899ec1f74e523ed3fc08947))
* score a CVSS 3.x rating when the vulnerability's own vector is not 3.x ([18eafa0](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/18eafa0f9ff25b33e1e4f795f891246765bddfc2))
* ship an opt-in pages bundle of the plugin's Search records and finding page ([d3201af](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/d3201afced2fdce189150cdb3e02c6c67bc8b7b5))
* ship an opt-in pages bundle of the plugin's Search records and finding page ([bf12063](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/bf1206358c995fadf61fdf5dbd8715f7065389f5))


### Bug Fixes

* skip a fallback rating whose vector declares another version ([c47e349](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/c47e3495325acbe7aa0f15ab076e5b854835aa8a))
* sort the pages bundle test's imports ([3b8e7c8](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/3b8e7c8baea6de8ed9c97e77ca9bb27700620e54))

## [0.1.3](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.1.2...v0.1.3) (2026-12-17)


### Bug Fixes

* name an exposure by its id in the coalfire-finding Search ([cd1a13e](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/cd1a13e864c152c3fefab87ae4cff97de8085194))
* name an exposure by its id in the coalfire-finding Search ([a74c1c0](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/a74c1c0c5326cde7769c5d33985930ccec5f8538))
* raise the fedramp_20x_vdr floor and CI pin to v0.5.16 ([5fd2479](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/5fd24795fd2d78c4fb8a498df79cfaaefa934954))

## [0.1.2](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.1.1...v0.1.2) (2026-12-16)


### Bug Fixes

* run on computing_core 0.16 and fedramp_20x_vdr 0.5.14, on tap v0.8.0 ([a9e7704](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/a9e77045af6aa2194bf848cdf4c8add0f1edbbb1))
* run on computing_core 0.16 and fedramp_20x_vdr 0.5.14, on tap v0.8.0 ([3d42d9e](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/3d42d9e71b9995ae134f9011bf9c56aab904dd88))

## [0.1.1](https://github.com/unified-systems-com/coalfire-vdr-tap/compare/v0.1.0...v0.1.1) (2026-12-12)


### Features

* coalfire-pain and coalfire-summary can be limited to one finding source ([14a7508](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/14a7508ebd3b9dcf8a8276b65faedb1d7f3922c3))
* coalfire-pain and coalfire-summary can be limited to one finding source ([a09f976](https://github.com/unified-systems-com/coalfire-vdr-tap/commit/a09f976316f11511ebb9ad7c5b5aa144a5f74817))
