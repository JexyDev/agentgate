# Portfolio & LinkedIn Content Pack — AgentGate

*Status: Draft ready for manual review and posting. No content has been published automatically.*

## 1. Evidence brief (verified from this repo)
- **Repository:** `https://github.com/JexyDev/agentgate` (MIT, public)
- **Stack:** Node.js 22 (strict TypeScript 5.8), built-in `node:sqlite` + PostgreSQL 16 RLS migrations, React 19, Vite 6, Tailwind CSS 4, Zod 3.25, Docker (non-root), GitHub Actions CI.
- **Verified tests:** `14/14` passing via `node:test` (`npm test`).
- **Verified benchmark:** `2,483 invocations/sec`, `p50 0.332 ms`, `p95 0.577 ms` (500 iterations, in-memory dry-run).
- **Key limitations stated honestly:** Upstream MCP execution currently uses a built-in sandbox tool registry; live PostgreSQL repository adapter and remote HTTP proxy forwarding are planned for v1.1.

## 2. LinkedIn Projects section summary (English)
**AgentGate — Open-Source MCP Security Gateway & Observability Control Plane**
Designed and built a multi-tenant control plane for Model Context Protocol (MCP) tool invocations in TypeScript, Node.js 22, and React 19. Implemented a 5-stage interception pipeline (tenant/quarantine check, token-bucket rate limiting, DLP secret/PII redaction including Indonesian NIK, priority policy engine, and HITL approval queue), AES-256-GCM secret vault, SHA-256 hash-chain audit log, HMAC-signed webhook DLQ, PostgreSQL 16 RLS migrations, and GitHub Actions CI.

## 3. LinkedIn post draft (Bahasa Indonesia — EYD V)
Saat menghubungkan agen AI ke tool eksternal lewat Model Context Protocol (MCP), ada tiga celah yang sering terlewat: perintah destruktif tanpa persetujuan manusia, kebocoran API key/PII ke log, dan absennya jejak audit yang tahan modifikasi.

Saya membangun **AgentGate** (`github.com/JexyDev/agentgate`, open-source MIT) sebagai ruang kendali keamanan multi-tenant untuk alur kerja MCP.

Beberapa keputusan teknis yang saya terapkan:
- **Pipeline intersepsi 5 tahap:** cek status karantina & isolasi tenant → token-bucket rate limiter → pemindai DLP (AWS/OpenAI/GitHub token, JWT, kartu kredit Luhn, NIK Indonesia) → evaluator kebijakan berbasis prioritas → eksekusi sandbox atau antrean Human-in-the-Loop (HITL).
- **Vault & audit:** kredensial dienkripsi dengan AES-256-GCM (respons API hanya menampilkan preview tersamar) dan setiap mutasi sensitif dirangkai dalam hash chain SHA-256 yang bisa diverifikasi ulang.
- **RBAC fail-closed 5 peran:** `owner`, `security_admin`, `developer`, `approver`, dan `auditor`, lengkap dengan API key ber-scope (`ag_live_...`).
- **Verifikasi terukur:** 14/14 tes otomatis (`node:test`) lulus, typecheck/lint/format/build hijau, dan benchmark dry-run pipeline in-memory mencatat `p50 0.332 ms` / `p95 0.577 ms` (500 iterasi di Node.js 22).

Catatan keterbatasan v1.0.0: eksekusi tool upstream saat ini memakai sandbox bawaan dan persistensi lokal memakai `node:sqlite` (skema PostgreSQL 16 + RLS sudah disiapkan untuk tahap berikutnya).

Repositori publik: `https://github.com/JexyDev/agentgate`

Menurut Anda, guardrail apa yang paling krusial sebelum memberi agen AI akses ke tool produksi?

#TypeScript #ModelContextProtocol #AppSec #SoftwareEngineering #OpenSource
