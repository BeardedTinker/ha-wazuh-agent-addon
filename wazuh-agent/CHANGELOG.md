# Changelog

## [1.2.7](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.6...v1.2.7) (2026-12-24)

- Bundled Wazuh Agent: 4.14.12-1
- Requires Wazuh Manager: 4.14.12 or newer

### Bug Fixes

* **deps:** update dependency wazuh-agent to v4.14.12-1 ([#60](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/60)) ([00b8fae](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/00b8fae24bcf7480410275d95c6c84063ce5e5ec))
* Avoid a `grep -q` race under `pipefail` when checking for existing `<disabled>` settings during agent startup.

## [1.2.6](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.5...v1.2.6) (2026-11-25)

- Bundled Wazuh Agent: 4.14.10-1
- Requires Wazuh Manager: 4.14.10 or newer

### Bug Fixes

* preserve ossec.conf permissions ([#61](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/61)) ([1d51fb9](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/1d51fb93cdd2e93c9724e7716802121c7542cb73)), closes [#59](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/59)

### Contributors

* Co-authored with [@cyclingroo](https://github.com/cyclingroo), who reported the regression, identified the root cause, and proposed preserving the expected file metadata.
* Thanks to [@sloslacker](https://github.com/sloslacker) for independently confirming the profile-specific workaround.

## [1.2.5](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.4...v1.2.5) (2026-11-21)

- Bundled Wazuh Agent: 4.14.10-1
- Requires Wazuh Manager: 4.14.10 or newer

### Bug Fixes

* explicitly disable automatic enrollment ([#55](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/55)) ([d8890b6](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/d8890b6f863c853b64aca1b49f54dee702a0b86f)), closes [#54](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/54)

### Contributors

* Co-authored with [@brianjeden](https://github.com/brianjeden), who reported the bug, identified the root cause, and proposed the fix.

## [1.2.4](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.3...v1.2.4) (2026-11-11)

- Bundled Wazuh Agent: 4.14.10-1
- Requires Wazuh Manager: 4.14.10 or newer

### Bug Fixes

* **release:** classify Wazuh Agent updates as releasable ([#52](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/52)) ([ff95701](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/ff9570121f731953333c3f7fd2136320ed0c33e1))

## [1.2.3](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.2...v1.2.3) (2026-10-17)

- Bundled Wazuh Agent: 4.14.9-1
- Requires Wazuh Manager: 4.14.9 or newer

### Bug Fixes

* **docs:** update Wazuh 4.14.9 compatibility ([#48](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/48)) ([bf55ea1](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/bf55ea1c42b6e033f9c1c692943dd087dc97d05f))

## [1.2.2](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.1...v1.2.2) (2026-09-30)

- Bundled Wazuh Agent: 4.14.8-1
- Requires Wazuh Manager: 4.14.8 or newer

### Bug Fixes

* **deps:** update Wazuh Agent to 4.14.8-1 ([25ede68](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/25ede687159cedfde3415131827584f9a578844b))

## [1.2.1](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.2.0...v1.2.1) (2026-09-24)


### Bug Fixes

* validate Wazuh manager address ([79cc388](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/79cc388301216964b91a459dd2fa620ff1ec069f))

## [1.2.0](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.1.3...v1.2.0) (2026-09-21)

- Bundled Wazuh Agent: 4.14.7-1
- Requires Wazuh Manager: 4.14.7 or newer

### Features

* mark Wazuh 4.14.7 compatibility boundary ([3bc42b6](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/3bc42b6c0adf863a9f0d092d7f58af60557f1b35))


### Bug Fixes

* **deps:** update Wazuh Agent to 4.14.7 ([74b6415](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/74b64157b0b2a0e3602dcec213334d64dbde34b3))

## [1.1.3](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.1.2...v1.1.3) (2026-09-15)

- Bundled Wazuh Agent: 4.14.4-1
- Requires Wazuh Manager: 4.14.4 or newer

### Bug Fixes

* harden Wazuh agent lifecycle ([0639b1d](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/0639b1d40cf5f7f5fda601b40a87ca65b9e08486))
* reduce inherited image vulnerabilities ([e9deb72](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/e9deb7252832b678aa00875d3d01c4beb615ed34))

## [1.1.2](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.1.1...v1.1.2) (2026-09-13)

- Bundled Wazuh Agent: 4.14.4-1
- Requires Wazuh Manager: 4.14.4 or newer

### Bug Fixes

* move base image selection into Dockerfile ([7c4d4de](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/7c4d4de66eaf0cb044910e19242b699ab8076438))
* update Trivy security action ([85986f0](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/85986f035420fd13bc56b60c32f7177900c6389d))

## [1.1.1](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.1.0...v1.1.1) (2026-09-13)

- Bundled Wazuh Agent: 4.14.4-1
- Requires Wazuh Manager: 4.14.4 or newer

### Bug Fixes

* remove redundant add-on default ([479ad00](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/479ad002d4abfdc8d692082daaa4e671812a0cb5))
* update add-on manifest for current Supervisor ([d3883cc](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/d3883cc81fdcd28a7d715e1e7ab5153a985c6a81))

## [1.1.0](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.8...v1.1.0) (2026-09-10)

- Bundled Wazuh Agent: 4.14.4-1
- Requires Wazuh Manager: 4.14.4 or newer

### Features

* release passwordless enrollment with deterministic builds ([#33](https://github.com/BeardedTinker/ha-wazuh-agent-addon/issues/33)) ([ea5fef5](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/ea5fef5ccf3374f4120c8917455e4e38b621ac69))


### Bug Fixes

* **ci:** validate add-on and all architectures ([ea5fef5](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/ea5fef5ccf3374f4120c8917455e4e38b621ac69))

## [1.0.8](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.7...v1.0.8) (2026-03-04)


### Bug Fixes

* machine-id is now restored, pulled or created ([cb933b5](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/cb933b5ca4caa1dce88a96ff0f1677b994a1b6da))
* machine-id is now restored, pulled or created ([5cad592](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/5cad5929c8d8d79fc27fc996a7cd71d02c491a17))

## [1.0.7](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.6...v1.0.7) (2026-03-04)


### Bug Fixes

* final fix ([3b82d30](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/3b82d303a187e09f262ba73a066cc7559718e2e0))
* final fix ([9b0335c](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/9b0335c2c1fc217a6de7b72c2d665a1c9ad672c1))

## [1.0.6](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.5...v1.0.6) (2026-03-04)


### Bug Fixes

* version ([26aea75](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/26aea755824a3cefc50de45ac73be284f71634be))

## [1.0.5](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.4...v1.0.5) (2026-03-04)


### Bug Fixes

* manual machine-id creation ([4670aeb](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/4670aebb3788eb817e6e341725de01f1321614fc))
* manual machine-id creation ([734c57e](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/734c57ed883102fdc78ad0b47e0fa2d382619b7b))

## [1.0.4](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.3...v1.0.4) (2026-03-04)


### Bug Fixes

* versioning ([6d08a59](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/6d08a5933cd7d8b8812aaf23bfc267f3f52fbc38))

## [1.0.3](https://github.com/BeardedTinker/ha-wazuh-agent-addon/compare/v1.0.2...v1.0.3) (2026-03-04)


### Bug Fixes

* fixing etc and machine-id in docker ([6190298](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/61902983bfd2130f0aee9032007f19e56646ed80))
* fixing etc and machine-id in docker ([705488d](https://github.com/BeardedTinker/ha-wazuh-agent-addon/commit/705488d4d7295ca74428a8906923a11e274d1851))

## 1.0.2

### Improvements
- Stabilized agent startup
- Improved persistent key handling

### Fixes
- Enrollment persistence issue

## 1.0.1

### Fixes
- Agent startup reliability

## 1.0.0

### Initial release
- Wazuh Agent for Home Assistant

## 0.3.0
- Production-grade release
- Persistent agent enrollment keys
- Auto-enrollment loop prevention
- Minimal security profile
- Journald-first log collection
- Configuration validation and hardening
- Documentation overhaul

## 0.2.x
- Initial public development
- Enrollment logic fixes
- Add-on storage handling
- Debug tooling

## 0.1.0
- Proof of concept
