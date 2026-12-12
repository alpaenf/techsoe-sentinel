# TechSoe Sentinel — Universal AI Remediation Guide

> A Security Product by TechSoe (https://techsoe.com)  
> Motto: *"Detect Vulnerabilities. Fix Securely. Verify Everything."*

## Purpose

Template instruksi universal ini digunakan oleh `techsoe-sentinel remediate --agent universal` untuk menghasilkan panduan perbaikan kerentanan keamanan yang dapat dipakai oleh AI coding assistant mana pun maupun developer secara langsung.

## Mandatory Rules

1. Pertahankan seluruh business logic aplikasi; jangan mengubah bagian kode yang tidak terkait temuan keamanan.
2. Terapkan perbaikan minimal, idiomatis, dan berbasis standar (OWASP ASVS, OWASP Top 10, MITRE CWE, NIST SSDF).
3. Jangan pernah menyimpan kredensial atau secret secara hardcoded di dalam source code.
4. Tambahkan atau perbarui regression test untuk setiap temuan yang mensyaratkan pengujian regresi.
5. AI coding agent bukan sumber kebenaran tunggal — jalankan `techsoe-sentinel verify` setelah perbaikan.
