# Portfolio & LinkedIn Content Pack — AgentGate v1.2.0

*Status: Draft ready for manual review and posting. No content has been published automatically.*

## 1. Evidence brief (verified from this repo, Dec 28, 2026)
- **Repository:** `https://github.com/JexyDev/agentgate` (MIT, public, `v1.2.0` on `main`)
- **Stack:** Node.js 22 (strict TypeScript 5.8), built-in `node:sqlite` + PostgreSQL 16 `FORCE RLS` migrations & transaction helper, React 19, Vite 6, Tailwind CSS 4, Zod 4.6, Docker (non-root), GitHub Actions CI.
- **Verified tests:** `23/23` passing across `10` suites via `node:test` (`npm test` / `npm run verify`).
- **Verified benchmark smoke (`verify-all.sh`, 100 iterations, in-memory dry-run):** `1,565 invocations/sec`, `p50 0.492 ms`, `p95 1.123 ms`, `p99 5.402 ms` *(does not measure network or production DB RTT)*.
- **Key limitations stated honestly:** Local runtime persistence still defaults to `node:sqlite`; full live PostgreSQL repository wiring and Playwright browser E2E tests are planned for v1.3+.

## 2. LinkedIn Projects section summary (English)
**AgentGate — Open-Source MCP Security Gateway & Observability Control Plane**
Designed and built a multi-tenant control plane for Model Context Protocol (MCP) tool invocations in TypeScript, Node.js 22, and React 19. Implemented a 5-stage interception pipeline (tenant/quarantine/paused-server checks, token-bucket rate limiting, DLP secret/PII redaction including Indonesian NIK, priority policy engine, and HITL approval queue), AES-256-GCM secret vault, SHA-256 hash-chain audit log, HMAC-signed webhook DLQ, HTTP upstream proxy with hardened SSRF defenses (`v1.1.1`), PostgreSQL 16 `FORCE RLS` transaction helper, full CRUD UI/API parity (`v1.2.0`), and GitHub Actions CI (`23/23` automated tests passing across `10` suites).

## 3. LinkedIn post draft (Bahasa Indonesia — EYD V, Post #6 Bug-Hunt Angle)
Setelah merilis proyek belajar open-source AgentGate (v1.1.0), saya melakukan sesi bug-hunt terhadap kode sendiri sebelum menambah fitur baru — dan justru menemukan beberapa celah klasik yang mudah terlewat.

Saat menguji ulang gateway MCP multi-tenant yang saya bangun dengan TypeScript dan Node.js 22, ada tiga temuan nyata yang langsung saya perbaiki di rilis v1.1.1 (PR #4 pada branch main):

1. Celah bypass pada validasi SSRF (webhook dan upstream proxy)
Pengecekan host yang hanya menyaring localhost atau rentang IPv4 dasar ternyata bisa ditembus variasi IPv6 loopback ([::1]), IPv4-mapped IPv6 ([::ffff:127.0.0.1]), rentang CGNAT (100.64.0.0/10), trailing dot (localhost.), serta domain lokal (.local dan .internal).

2. Akses properti warisan di policy engine
Membaca argumen tool tanpa membatasi ke own-properties (hasOwnProperty) dan tanpa memblokir __proto__, constructor, atau prototype berisiko memicu lookup properti yang tidak diinginkan saat evaluasi aturan.

3. Edge-case validasi input dan state lifecycle
Parameter query seperti limit=abc sebelumnya memicu error datatype mismatch di SQLite. Selain itu, secret Vault yang sudah di-revoke dan upaya menonaktifkan owner aktif terakhir perlu ditolak eksplisit dengan HTTP 409.

Status terbaru di branch main (v1.2.0, PR #5): kontrol pause server di Stage 1 gateway, paritas CRUD UI/API, dan 23/23 tes otomatis (10 suites) lulus lewat npm run verify serta GitHub Actions CI.

Keterbatasan jujur: ini tetap proyek belajar pribadi (siswa SMK PPLG), bukan produk produksi yang sudah diaudit pentester eksternal, dan runtime lokal masih memakai node:sqlite.

Repositori publik (MIT): https://github.com/JexyDev/agentgate

Menurut Anda, celah validasi input atau edge-case SSRF apa yang paling sering lolos saat code review awal?

#SoftwareEngineering #ApplicationSecurity #TypeScript #LearningInPublic
