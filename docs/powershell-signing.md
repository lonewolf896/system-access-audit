# Signing PowerShell Scripts (Authenticode)

All PowerShell scripts in this project must be Authenticode-signed before deployment to production systems. This document covers the full signing workflow — from obtaining or creating a code-signing certificate through to verifying signatures and configuring execution policy.

---

## Why signing matters

These scripts run with elevated privileges on production systems. Authenticode signatures ensure:

- **Integrity** — any modification to a signed script after signing breaks the signature and PowerShell will refuse to run it under `AllSigned` or `RemoteSigned` execution policy.
- **Authenticity** — the signature ties the script to a specific certificate, proving it came from a known source.
- **Audit trail** — the signing timestamp (if a TSA is used) proves when the script existed in a known-good state, independent of the certificate's expiry.

---

## Certificate options

### Option A — Enterprise PKI (recommended for production)

If your organisation runs Active Directory Certificate Services (ADCS):

1. Open **certmgr.msc** or use the Certificate MMC snap-in.
2. Request a certificate from the **Code Signing** template (your PKI administrator must have published this template).
3. The issued certificate will land in **Personal > Certificates** for the current user.

Verify the certificate is present:

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert
```

### Option B — Commercial certificate

Purchase a code-signing certificate from a trusted CA (DigiCert, Sectigo, GlobalSign, etc.). Import the PFX:

```powershell
Import-PfxCertificate -FilePath "codesign.pfx" -CertStoreLocation Cert:\CurrentUser\My
```

### Option C — Self-signed certificate (lab/testing only)

> **Do not use self-signed certificates in production.** They provide integrity but not authenticity — anyone can create a self-signed cert with any subject name.

```powershell
$cert = New-SelfSignedCertificate `
    -Subject "CN=System Audit Tool (Dev)" `
    -Type CodeSigningCert `
    -CertStoreLocation Cert:\CurrentUser\My `
    -KeyUsage DigitalSignature `
    -KeyAlgorithm RSA `
    -KeyLength 4096 `
    -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddYears(2)

# Trust it on this machine so scripts will actually run
$rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new("Root", "CurrentUser")
$rootStore.Open("ReadWrite")
$rootStore.Add($cert)
$rootStore.Close()

$pubStore = [System.Security.Cryptography.X509Certificates.X509Store]::new("TrustedPublisher", "CurrentUser")
$pubStore.Open("ReadWrite")
$pubStore.Add($cert)
$pubStore.Close()

Write-Host "Thumbprint: $($cert.Thumbprint)"
```

---

## Signing the scripts

### 1. Locate your code-signing certificate

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
$cert | Format-List Subject, Thumbprint, NotAfter
```

If you have multiple code-signing certificates, select by thumbprint:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq "YOUR_THUMBPRINT_HERE" }
```

### 2. Sign all scripts in one pass

Run this from the repository root. It signs every `.ps1` file in the `powershell/` directory tree and uses a public timestamp authority (TSA) so signatures remain valid after the certificate expires.

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1

Get-ChildItem -Path .\powershell -Recurse -Filter *.ps1 | ForEach-Object {
    $result = Set-AuthenticodeSignature `
        -FilePath $_.FullName `
        -Certificate $cert `
        -TimestampServer "http://timestamp.digicert.com" `
        -HashAlgorithm SHA256

    if ($result.Status -eq "Valid") {
        Write-Host "Signed: $($_.Name)"
    } else {
        Write-Warning "FAILED: $($_.Name) — $($result.StatusMessage)"
    }
}
```

Alternative timestamp servers if DigiCert is unavailable:

```
http://timestamp.sectigo.com
http://timestamp.globalsign.com/scripts/timstamp.dll
http://tsa.starfieldtech.com
```

### 3. Verify all signatures

```powershell
Get-ChildItem -Path .\powershell -Recurse -Filter *.ps1 | ForEach-Object {
    $sig = Get-AuthenticodeSignature -FilePath $_.FullName
    $status = $sig.Status
    $color  = if ($status -eq "Valid") { "Green" } else { "Red" }
    Write-Host "$status  $($_.Name)" -ForegroundColor $color
}
```

All scripts should report `Valid`. Any `HashMismatch` means the file was modified after signing. `NotSigned` means the signing step was skipped for that file.

---

## Configuring execution policy

After signing, set the execution policy so only signed scripts run. Apply at the machine level on managed endpoints:

```powershell
# Requires an elevated prompt
Set-ExecutionPolicy AllSigned -Scope LocalMachine
```

`AllSigned` requires every script and module loaded to carry a valid Authenticode signature from a trusted publisher. This is the strictest policy and the correct setting for production audit hosts.

On developer machines where you are actively editing scripts, `RemoteSigned` is acceptable — it only requires signatures on scripts downloaded from the internet, not local files:

```powershell
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
```

---

## Re-signing after changes

Any edit to a `.ps1` file — including adding a comment or a blank line — invalidates its signature. The `# SIG # Begin signature block` section appended by `Set-AuthenticodeSignature` must be regenerated.

Establish a workflow:

1. Make code changes.
2. Run the full test suite: `Invoke-Pester -Path .\powershell\tests\ -Output Detailed`
3. Re-sign all scripts using the command in step 2 above.
4. Verify signatures.
5. Commit the signed files (the signature block is embedded in the `.ps1` file itself).

If CI/CD is involved, store the signing certificate as a secret and call `Set-AuthenticodeSignature` as a post-test pipeline step before artefact publication.

---

## Checking a signature in detail

```powershell
$sig = Get-AuthenticodeSignature -FilePath .\powershell\Invoke-SystemAudit.ps1
$sig | Format-List *
```

Key fields to verify:

| Field | Expected value |
|---|---|
| `Status` | `Valid` |
| `SignerCertificate.Subject` | Your organisation's CN |
| `SignerCertificate.NotAfter` | Has not expired |
| `TimeStamperCertificate` | Present — confirms a TSA was used |
| `HashAlgorithm` | `sha256` |

---

## Troubleshooting

**`UnknownError` or `NotTrusted` when verifying**

The signing certificate's root CA is not in the machine's Trusted Root store. Import the CA chain:

```powershell
Import-Certificate -FilePath "root-ca.cer" -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath "intermediate-ca.cer" -CertStoreLocation Cert:\LocalMachine\CA
```

**`HashMismatch`**

The file was modified after signing. Re-sign it.

**`Set-AuthenticodeSignature` fails with "The system cannot find the file specified"**

Check the path and confirm the certificate is in `Cert:\CurrentUser\My`, not `Cert:\LocalMachine\My`. Use the full path or `cd` to the repo root first.

**Timestamp server times out**

Try an alternative TSA from the list above. The script will still sign without a timestamp (`-TimestampServer` is optional), but the signature will stop being trusted once the certificate expires.
