### Compliance frameworks and baselines

- **[ANSSI-BP-028]** ANSSI. *Recommandations de configuration d'un système GNU/Linux* (guide ANSSI-BP-028). v2.0, 3 Oct 2022. https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux — R1–R80 with four levels; site uses bot protection, R-numbers cross-checked against ComplianceAsCode. (status: current)
- **[CAC-ANSSI]** ComplianceAsCode project. *controls/anssi.yml*. master, accessed 2026-12-10. https://github.com/ComplianceAsCode/content/blob/master/controls/anssi.yml — machine-readable transcription of ANSSI-BP-028 v2.0 recommendations and levels. (status: current)
- **[CIS-BENCH]** Center for Internet Security. *CIS Benchmarks*. Ubuntu 22.04 v3.0.0, RHEL 9 v3.0.1 (as of 2026-12-10). https://www.cisecurity.org/cis-benchmarks — per-product Level 1/Level 2 configuration baselines. (status: current)
- **[DISA-STIG]** DISA. *Security Technical Implementation Guides (STIGs) library*. RHEL 9 V2R10, Ubuntu 22.04 V2R8 (as of 2026-12-10). https://public.cyber.mil/stigs/ — DoD SRGs and product STIGs, CAT I/II/III. (status: current)
- **[NIST-800-53R5]** NIST. *SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations*. Sep 2020, release 5.2.0 27 Aug 2025. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final — control catalog used for the NIST column of the mappings. (status: current)
- **[NIST-800-53AR5]** NIST. *SP 800-53A Rev. 5, Assessing Security and Privacy Controls*. Jan 2022. https://csrc.nist.gov/pubs/sp/800/53/a/r5/final — examine/interview/test assessment methods. (status: current)
- **[NIST-800-190]** NIST. *SP 800-190, Application Container Security Guide*. Sep 2017. https://csrc.nist.gov/pubs/sp/800/190/final — container host and runtime risks. (status: current)
- **[NIST-800-207]** NIST. *SP 800-207, Zero Trust Architecture*. Aug 2020. https://csrc.nist.gov/pubs/sp/800/207/final — zero-trust tenets and deployment models. (status: current)
- **[NIST-800-218]** NIST. *SP 800-218, Secure Software Development Framework (SSDF) v1.1*. Feb 2022. https://csrc.nist.gov/pubs/sp/800/218/final — PO/PS/PW/RV secure development practices. (status: current)
- **[ISO-27001-2022]** ISO/IEC. *ISO/IEC 27001:2022 Information security management systems — Requirements*. 2022. https://www.iso.org/standard/27001 — 93 Annex A controls in four themes. (status: current)
- **[SECNUMCLOUD]** ANSSI. *SecNumCloud* qualification framework. v3.2, 8 Mar 2022. https://cyber.gouv.fr/secnumcloud — requirements for qualified cloud service providers. (status: current)
- **[NIAP-OSPP]** NIAP. *Protection Profile for General Purpose Operating Systems*. v4.3, 27 Sep 2022. https://www.niap-ccevs.org/protectionprofiles/469 — Common Criteria PP used for Linux evaluations. (status: current)
- **[FIPS-140-3]** NIST. *FIPS 140-3, Security Requirements for Cryptographic Modules*. Mar 2019, effective 22 Sep 2019. https://csrc.nist.gov/pubs/fips/140-3/final — current cryptographic module standard. (status: current)
- **[CMVP]** NIST. *Cryptographic Module Validation Program*. accessed 2026-12-10. https://csrc.nist.gov/projects/cryptographic-module-validation-program — certificate search; FIPS 140-2 certificates moved to historical in Sep 2026. (status: current)

### Compliance tooling

- **[OPENSCAP]** OpenSCAP project. *OpenSCAP*. accessed 2026-12-10. https://www.open-scap.org/ — SCAP scanner (`oscap`). (status: current)
- **[OSCAP-MANUAL]** OpenSCAP project. *OpenSCAP User Manual*. 1.3. https://static.open-scap.org/openscap-1.3/oscap_user_manual.html — evaluation, tailoring, ARF, remediation generation. (status: current)
- **[CAC]** ComplianceAsCode project. *content*. master, accessed 2026-12-10. https://github.com/ComplianceAsCode/content — source of SSG datastreams and profiles. (status: current)
- **[CAC-DOCS]** ComplianceAsCode project. *ComplianceAsCode documentation*. https://complianceascode.readthedocs.io/en/latest/ — developer and user guide. (status: current)
- **[DEB-SSG]** Debian. *ssg-debian package*. bookworm. https://packages.debian.org/bookworm/ssg-debian — Debian SSG datastreams. (status: current)
- **[UBUNTU-USG]** Canonical. *Ubuntu Security Guide documentation*. accessed 2026-12-10. https://documentation.ubuntu.com/security/docs/compliance/usg/ — CIS/DISA-STIG tooling for Ubuntu Pro. (status: current)
- **[RH-SECDATA]** Red Hat. *Red Hat Security Data (OVAL/CSAF)*. accessed 2026-12-10. https://access.redhat.com/security/data — vendor vulnerability data reflecting backports. (status: current)
- **[RHEL9-HARDENING]** Red Hat. *Red Hat Enterprise Linux 9 — Security hardening*. https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index — RHEL hardening and SCAP usage. (status: current)
