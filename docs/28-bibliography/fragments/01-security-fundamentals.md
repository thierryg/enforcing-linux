# Bibliography fragment: chapter 01 — Security fundamentals (workstream A)

<!-- Merged by `make bibliography`. Format: - **[KEY]** Author. *Title*. Version, date. URL. — annotation. (status: …) -->

### Security principles and models

- **[SALTZER75]** J. H. Saltzer, M. D. Schroeder. *The Protection of Information in Computer Systems*. Proceedings of the IEEE 63(9), 1975. https://www.cs.virginia.edu/~evans/cs551/saltzer/ — origin of least privilege, fail-safe defaults, economy of mechanism, separation of privilege and complete mediation. (status: historical)
- **[TCSEC85]** U.S. Department of Defense. *Trusted Computer System Evaluation Criteria* ("Orange Book"). DoD 5200.28-STD, 1985-12. https://csrc.nist.gov/csrc/media/publications/conference-paper/1998/10/08/proceedings-of-the-21st-nissc-1998/documents/early-cs-papers/dod85.pdf — definition of the trusted computing base and of mandatory access control. (status: historical)

### Standards and government guidance

- **[NIST-800-207]** NIST (S. Rose, O. Borchert, S. Mitchell, S. Connelly). *Zero Trust Architecture*. SP 800-207, 2020-08. https://csrc.nist.gov/pubs/sp/800/207/final — reference definition of zero trust used in 01.4. (status: current)
- **[NIST-800-160]** NIST (R. Ross, M. Winstead, M. McEvilley). *Engineering Trustworthy Secure Systems*. SP 800-160 Vol. 1 Rev. 1, 2022-11. https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final — systems security engineering principles behind security by design. (status: current)
- **[NIST-800-53]** NIST. *Security and Privacy Controls for Information Systems and Organizations*. SP 800-53 Rev. 5 (update 1), 2020-09/2020-12. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final — control catalog (AC-5 separation of duties, AC-6 least privilege, CM-7 least functionality). (status: current)
- **[CISA-SBD]** CISA and partner agencies. *Secure by Design*. 2023–, web page. https://www.cisa.gov/securebydesign — secure-by-default product principles cited in 01.5 and 01.16. (status: current)

### Linux kernel documentation

- **[KDOC-LSM]** Linux kernel community. *Linux Security Module Usage*. v7.4-rc6, 2026. https://docs.kernel.org/admin-guide/LSM/index.html — LSM list and selection, used for the MAC principle mappings. (status: current)
- **[KDOC-SELFPROT]** Linux kernel community. *Kernel Self-Protection*. v7.4-rc6, 2026. https://docs.kernel.org/security/self-protection.html — kernel-side memory safety and attack surface reduction goals. (status: current)
- **[KSPP-SETTINGS]** Kernel Self Protection Project. *Recommended Settings*. Accessed 2026-12-10. https://kspp.github.io/Recommended_Settings — baseline for the principle-to-Kconfig mappings. (status: current)
- **[MAN-CAPABILITIES]** M. Kerrisk et al. *capabilities(7)*. Linux man-pages, 2026. https://man7.org/linux/man-pages/man7/capabilities.7.html — capability-based security and least privilege on Linux. (status: current)
- **[MAN-LOCKDOWN]** Linux man-pages project. *kernel_lockdown(7)*. 2026. https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html — lockdown as separation between root and the kernel (01.17). (status: current)
