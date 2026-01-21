DIGITAL FORENSIC INVESTIGATION TOOL

A Comprehensive System for the Collection, Preservation, Analysis and Visualisation of Digital Evidence

ABSTRACT

The Digital Forensic Investigation Tool is a comprehensive web-based forensic analysis framework designed to assist investigators in the systematic acquisition, preservation, examination, and reporting of digital evidence obtained from compromised systems. The system integrates cryptographic hashing, Shannon entropy analysis, hex dump inspection, and interactive visual analytics within a unified investigative platform.

Backed by a MySQL database, the tool ensures structured evidence management, traceability, and reproducibility of forensic procedures. The primary objective of the system is to maintain forensic integrity while enabling investigators to derive meaningful insights from digital artefacts in a controlled and auditable environment.

CHAPTER 1 – INTRODUCTION
1.1 Background

With the exponential growth of digital devices and online infrastructure, cybercrime has become increasingly sophisticated. Investigators are now required to analyse vast volumes of heterogeneous digital data such as logs, binaries, documents, and network artefacts. Traditional forensic workflows rely on multiple isolated tools for evidence acquisition, hashing, inspection, and reporting, which often results in fragmented analysis and procedural inconsistency.

1.2 Problem Statement

Modern digital investigations lack a unified system that ensures:
Secure evidence handling
Integrity verification
Low-level data inspection
Analytical visualisation
Automated documentation

This project proposes a single integrated solution to collect, preserve, analyse, and visualise data from compromised systems while maintaining forensic soundness.

CHAPTER 2 – AIM AND OBJECTIVES
2.1 Aim

To design and implement a scalable and modular digital forensic framework that supports secure evidence handling, analytical inspection, and investigator-centric reporting.

2.2 Objectives

To enable secure digital evidence acquisition
To preserve evidence using cryptographic hashing
To perform Shannon entropy analysis for anomaly detection
To allow hex dump inspection of binary artefacts
To provide visual analytics for forensic interpretation
To generate structured forensic reports

CHAPTER 3 – SYSTEM ARCHITECTURE

The system follows a layered architecture:

Investigator  
   ↓  
Web Interface (HTML/CSS/JS)  
   ↓  
Flask Backend (Python)  
   ↓  
MySQL Database  
   ↓  
Analytics Engines  
   ↓  
Report Generator  


Each layer is logically isolated, ensuring modularity, scalability, and maintainability.

CHAPTER 4 – TECHNOLOGY STACK
Layer	Technology
Backend	Python, Flask
Frontend	HTML, CSS, JavaScript
Database	MySQL
Security	Hashlib (MD5, SHA-512, SHA-256)
Analytics	Custom Python Modules
Visualisation	Chart.js / Matplotlib
Deployment	Localhost

CHAPTER 5 – FUNCTIONAL MODULES
5.1 Evidence Collection Module

Allows investigators to upload digital artefacts.
Each file is assigned a unique UUID and stored in a secure evidence directory while metadata is recorded in MySQL.

5.2 Evidence Preservation Module

Uses cryptographic hashing to ensure integrity.

Supported algorithms:

MD5
SHA-512
SHA-256

Any modification to evidence results in a hash mismatch, indicating tampering.

CHAPTER 6 – SHANNON ENTROPY ANALYSIS

Shannon entropy measures the randomness of data within a file.

Used to:

Detect encrypted or compressed files
Identify obfuscated malware
Flag suspicious binaries

Interpretation:

Low entropy → structured data
High entropy → encrypted/packed content

CHAPTER 7 – HEX DUMP ANALYSIS

Hex dump provides a raw binary view of digital artefacts.

Used to:

Inspect file headers (magic numbers)
Detect embedded payloads
Analyse executable structure
Identify hidden metadata

This enables investigators to perform low-level forensic inspection beyond surface metadata.

CHAPTER 8 – VISUAL ANALYTICS

The system includes interactive dashboards displaying:

Case density graphs
File size comparisons
Hash verification summaries
RBAC visualization

Visual analytics transforms raw forensic data into cognitive insights, enabling faster investigative reasoning.

CHAPTER 9 – DATABASE DESIGN (MySQL)

The MySQL database stores:

Investigator details
Evidence metadata
Hash values
Analysis logs
Report references

This ensures:

Traceability
Auditability
Reproducibility of investigations

CHAPTER 10 – HOW TO RUN THE PROJECT
Step 1 – Clone Repository

git clone https://github.com/Maverick-B9/Digital-Forensic-Tool.git
cd Digital-Forensic-Tool

Step 2 – Install Dependencies

pip install flask mysql-connector-python

Step 3 – Configure MySQL

Create database
Update credentials in .env file

Step 4 – Run Application

python app.py

Step 5 – Open in Browser
http://127.0.0.1:5000/

CHAPTER 11 – INVESTIGATOR WORKFLOW

Login

Upload evidence

Generate hash

Perform entropy analysis

Perform hex dump inspection

View visual analytics

Generate forensic report

CHAPTER 12 – LIMITATIONS

Not legally certified for courtroom use
No live memory acquisition
No kernel-level monitoring
No AI-based malware classification

CHAPTER 13 – FUTURE ENHANCEMENTS

Blockchain-based chain of custody
Court-admissible reporting system
Network packet analysis
Timeline reconstruction
AI-driven threat classification
Cloud-based evidence vault

LEGAL AND ETHICAL DISCLAIMER

This tool is developed strictly for educational and research purposes.
It must not be used for unauthorised surveillance, privacy invasion, or illegal investigations.

CONCLUSION

The Digital Forensic Investigation Tool stands as a unified, modular, and analytically powerful forensic framework. By integrating evidence preservation, entropy analysis, hex dump inspection, and visual analytics within a single platform, the system transforms fragmented investigative workflows into a coherent and auditable digital forensic ecosystem.
