<#
.SYNOPSIS
    Tests de détection SIEM & Antivirus INOFFENSIFS : déclenche des alertes de
    manière contrôlée pour vérifier que les règles de détection fonctionnent,
    puis journalise chaque test (pour le classeur de suivi).

.DESCRIPTION
    Exécute une série de tests bénins, chacun conçu pour « faire sonner » une
    règle AV/EDR/SIEM sans aucune action destructrice :
        EICAR (fichier de test AV), chaîne de test AMSI, télémétrie de
        reconnaissance (lecture seule), échecs d'authentification (event 4625),
        clé Run / tâche planifiée / compte local bénins (créés puis supprimés),
        PowerShell encodé, LOLBin certutil (local), arbre de processus.
    Chaque test se nettoie tout seul et est marqué comme un test.

    Le script pré-remplit le « Journal des tests » (classeur
    Suivi_Tests_Detection.xlsx) : ID, date/heure, technique, description,
    objectif, PC, exécutant, commande, détection attendue. Les colonnes de
    remontée AV/SIEM restent à compléter par le SOC.

    ⚠  À N'EXÉCUTER QUE SUR DES POSTES DE TEST DÉDIÉS, avec autorisation, et
       après avoir prévenu le SOC (pour éviter une réponse à incident inutile).
       Ce script ne contient aucun code malveillant, ne désactive aucune
       protection et ne dérobe aucune donnée.

.PARAMETER Tests
    Tests à exécuter (défaut : tous). Valeurs : EICAR, AMSI, Discovery,
    FailedLogons, RunKey, SchTask, LocalUser, EncodedPS, Certutil, ProcTree.

.PARAMETER LogPath
    Classeur de suivi (.xlsx) ou fichier .csv où journaliser. Défaut :
    Suivi_Tests_Detection.xlsx à côté du script.

.PARAMETER TestPC
    Nom du PC de test (pour la traçabilité). Défaut : nom de la machine.

.PARAMETER FailedLogonCount
    Nombre d'échecs d'authentification à générer (défaut : 5).

.PARAMETER IUnderstand
    Confirme que vous êtes bien sur un poste de test autorisé (évite l'invite).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-DetectionTests.ps1 -IUnderstand
    .\Invoke-DetectionTests.ps1 -Tests EICAR,AMSI,Discovery -IUnderstand

.NOTES
    Optionnel : module ImportExcel pour écrire directement dans le .xlsx (sinon
    journal .csv). Auteur : Valérian DUFOUR / Claude
#>
[CmdletBinding()]
param(
    [ValidateSet('EICAR','AMSI','Discovery','FailedLogons','RunKey','SchTask','LocalUser','EncodedPS','Certutil','ProcTree')]
    [string[]]$Tests = @('EICAR','AMSI','Discovery','FailedLogons','RunKey','SchTask','LocalUser','EncodedPS','Certutil','ProcTree'),
    [string]$LogPath = (Join-Path $PSScriptRoot 'Suivi_Tests_Detection.xlsx'),
    [string]$TestPC = $env:COMPUTERNAME,
    [int]$FailedLogonCount = 5,
    [switch]$IUnderstand
)
$ErrorActionPreference = 'Continue'
$RunId = [guid]::NewGuid().ToString('N').Substring(0,8)
$Marker = "ATTACK-DETECTION-VALIDATION-$RunId"
function Write-Step { param($m) Write-Host "[+] $m" -ForegroundColor Cyan }

# --------------------------------------------------------------------------
# Garde-fou
# --------------------------------------------------------------------------
Write-Host ""
Write-Host "  ================ TESTS DE DÉTECTION (INOFFENSIFS) ================" -ForegroundColor Yellow
Write-Host "  Ces tests déclenchent des alertes AV/SIEM sur CE poste."          -ForegroundColor Yellow
Write-Host "  À n'exécuter QUE sur un poste de TEST autorisé, SOC prévenu."      -ForegroundColor Yellow
Write-Host "  Identifiant de campagne : $RunId"                                  -ForegroundColor Yellow
Write-Host "  =================================================================" -ForegroundColor Yellow
if (-not $IUnderstand) {
    $ans = Read-Host "  Tapez OUI pour confirmer que vous êtes sur un poste de TEST autorisé"
    if ($ans -ne 'OUI') { Write-Host "  Annulé." -ForegroundColor Red; return }
}

$results = New-Object System.Collections.Generic.List[object]
function New-Result {
    param($Id,$Technique,$Categorie,$Description,$Objectif,$Commande,$Detection,$Statut)
    $results.Add([PSCustomObject]@{
        'ID Test'                       = "$Id-$RunId"
        'Date du test'                  = (Get-Date -Format 'dd-MM-yyyy')
        'Heure'                         = (Get-Date -Format 'HH:mm')
        'Technique (MITRE)'             = $Technique
        'Catégorie'                     = $Categorie
        'Description du test'           = $Description
        'Objectif / Pourquoi'           = $Objectif
        'PC de test'                    = $TestPC
        'Exécutant'                     = "$env:USERDOMAIN\$env:USERNAME"
        'Commande / Indicateur'         = $Commande
        'Détection attendue (AV/SIEM)'  = $Detection
    })
    Write-Host ("   [{0}] {1} -> {2}" -f $Statut, $Id, $Detection) -ForegroundColor (if($Statut -eq 'OK'){'Green'}else{'DarkYellow'})
}

# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------
if ($Tests -contains 'EICAR') {
    Write-Step "Test EICAR (fichier de test antivirus)..."
    $st='OK'; $path = Join-Path $env:TEMP 'det_test_eicar.com'
    try {
        $p1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}'
        $p2 = '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        Set-Content -Path $path -Value ($p1 + $p2) -Encoding ASCII -ErrorAction Stop
        Start-Sleep -Seconds 2
    } catch { $st='PARTIEL (AV a peut-être déjà bloqué)' }
    if (Test-Path $path) { Remove-Item $path -Force -ErrorAction SilentlyContinue }
    New-Result 'DT-EICAR' 'T1204' 'Antivirus' 'Écriture du fichier de test EICAR dans %TEMP%.' 'Valider la détection des signatures connues.' $path 'AV: EICAR-Test-File / SIEM: détection malware sur hôte.' $st
}
if ($Tests -contains 'AMSI') {
    Write-Step "Test chaîne AMSI..."
    $st='OK'
    try { $s = 'AMSI Test Sam' + 'ple: ' + '7e72c3ce-861b-4339-8740-0ac1484c1386'; [ScriptBlock]::Create($s).Invoke() | Out-Null } catch { }
    New-Result 'DT-AMSI' 'T1059.001' 'AMSI' 'Évaluation de la chaîne de test AMSI Microsoft.' 'Valider AMSI / inspection des scripts.' 'AMSI Test Sample (chaîne de test)' 'Defender/AMSI: AMSI Test Sample.' $st
}
if ($Tests -contains 'Discovery') {
    Write-Step "Test reconnaissance (lecture seule)..."
    $cmds = @('whoami /all','hostname','ipconfig /all','net user','net localgroup administrators','systeminfo','arp -a')
    if ($env:USERDNSDOMAIN) { $cmds += "nltest /dclist:$env:USERDNSDOMAIN" }
    foreach ($c in $cmds) { try { cmd.exe /c $c *> $null } catch {} }
    New-Result 'DT-DISCO' 'T1087/T1082/T1016' 'Reconnaissance' 'Commandes de reconnaissance en lecture seule.' 'Valider les règles de découverte hôte/compte.' ($cmds -join ' ; ') 'Règles host/account discovery.' 'OK'
}
if ($Tests -contains 'FailedLogons') {
    Write-Step "Test échecs d'authentification (event 4625)..."
    $st='OK'
    try {
        Add-Type -ErrorAction Stop -Namespace Win32 -Name NativeLogon -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError=true)]
public static extern bool LogonUser(string user, string domain, string pass, int type, int provider, out System.IntPtr token);
'@
        for ($i=1; $i -le $FailedLogonCount; $i++) { $tok=[IntPtr]::Zero; [void][Win32.NativeLogon]::LogonUser("det_test_$RunId",$env:COMPUTERNAME,"BadPass!$i-$RunId",2,0,[ref]$tok) }
    } catch { $st='PARTIEL' }
    New-Result 'DT-4625' 'T1110' 'Accès' ("{0} tentatives d'authentification locale échouées." -f $FailedLogonCount) 'Valider la détection de brute-force / 4625.' "LogonUser (compte factice det_test_$RunId)" 'Multiples échecs 4625 / brute-force.' $st
}
if ($Tests -contains 'RunKey') {
    Write-Step "Test clé Run (persistance)..."
    $st='OK'; $rk='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; $name="DetTest_$RunId"
    try { New-ItemProperty -Path $rk -Name $name -Value 'cmd.exe /c exit' -PropertyType String -Force -ErrorAction Stop | Out-Null; Start-Sleep -Milliseconds 500; Remove-ItemProperty -Path $rk -Name $name -Force -ErrorAction SilentlyContinue } catch { $st='PARTIEL' }
    New-Result 'DT-RUNKEY' 'T1547.001' 'Persistance' 'Ajout puis retrait d''une valeur bénigne dans HKCU..\Run.' 'Valider la détection de persistance (Autorun).' "$rk\$name = cmd.exe /c exit (retiré)" 'Modification clé de démarrage (Autorun).' $st
}
if ($Tests -contains 'SchTask') {
    Write-Step "Test tâche planifiée (persistance)..."
    $st='OK'; $tn="DetTest_Task_$RunId"
    try { schtasks.exe /Create /TN $tn /TR "cmd.exe /c exit" /SC ONCE /ST 23:59 /F *> $null; Start-Sleep -Milliseconds 500; schtasks.exe /Delete /TN $tn /F *> $null } catch { $st='PARTIEL' }
    New-Result 'DT-SCHTASK' 'T1053.005' 'Persistance' 'Création puis suppression d''une tâche planifiée bénigne.' 'Valider la détection de création de tâche planifiée.' "$tn (cmd.exe /c exit, supprimée)" 'Création tâche planifiée (event 4698).' $st
}
if ($Tests -contains 'LocalUser') {
    Write-Step "Test compte local (création/suppression)..."
    $st='OK'; $un="dettest_$RunId"
    try {
        $pw = ConvertTo-SecureString ("Aa1!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        New-LocalUser -Name $un -Password $pw -Description 'Compte de test detection (à supprimer)' -ErrorAction Stop | Out-Null
        Start-Sleep -Milliseconds 500
        Remove-LocalUser -Name $un -ErrorAction SilentlyContinue
    } catch { $st='PARTIEL' }
    New-Result 'DT-USER' 'T1136.001' 'Comptes' 'Création puis suppression d''un compte local de test.' 'Valider la détection de création de compte.' "$un (créé puis supprimé)" 'Création/suppression compte (4720/4726).' $st
}
if ($Tests -contains 'EncodedPS') {
    Write-Step "Test PowerShell encodé..."
    $st='OK'
    try { $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Host '$Marker'")); powershell -NoProfile -EncodedCommand $enc *> $null } catch { $st='PARTIEL' }
    New-Result 'DT-ENCPS' 'T1059.001' 'Exécution' 'Exécution de PowerShell -EncodedCommand (affichage bénin).' 'Valider la détection de PowerShell encodé/obfusqué.' 'powershell -EncodedCommand (Write-Host marqueur)' 'PowerShell encodé (Script Block Logging).' $st
}
if ($Tests -contains 'Certutil') {
    Write-Step "Test LOLBin certutil (local)..."
    $st='OK'; $in = Join-Path $env:TEMP "det_certutil_$RunId.txt"; $out = "$in.enc"
    try { Set-Content -Path $in -Value $Marker -Encoding ASCII; certutil.exe -encode $in $out *> $null; certutil.exe -decode $out "$in.dec" *> $null } catch { $st='PARTIEL' }
    Remove-Item $in,"$in.enc","$in.dec" -Force -ErrorAction SilentlyContinue
    New-Result 'DT-CERTUTIL' 'T1140/T1218' 'Défense' 'Encodage/décodage d''un fichier temporaire avec certutil (local, sans réseau).' 'Valider la détection d''usage de LOLBin.' 'certutil -encode/-decode (local)' 'Usage certutil / LOLBin.' $st
}
if ($Tests -contains 'ProcTree') {
    Write-Step "Test arbre de processus..."
    $st='OK'
    try { cmd.exe /c "powershell -NoProfile -Command ""Write-Host '$Marker'; Start-Process cmd -ArgumentList '/c exit' -WindowStyle Hidden""" *> $null } catch { $st='PARTIEL' }
    New-Result 'DT-PROCTREE' 'T1059' 'Exécution' 'Chaîne cmd -> powershell -> processus enfant bénin.' 'Valider la détection d''arbres de processus suspects.' 'cmd -> powershell -> cmd (bénin)' 'Arbre parent/enfant suspect.' $st
}

# --------------------------------------------------------------------------
# Journalisation
# --------------------------------------------------------------------------
Write-Step ("Journalisation de {0} test(s)..." -f $results.Count)
$wroteXlsx = $false
if ($LogPath -match '\.xlsx$' -and (Get-Module -ListAvailable -Name ImportExcel)) {
    try {
        Import-Module ImportExcel -ErrorAction Stop
        if (Test-Path $LogPath) {
            $results | Export-Excel -Path $LogPath -WorksheetName 'Journal des tests' -Append
        } else {
            $results | Export-Excel -Path $LogPath -WorksheetName 'Journal des tests' -AutoSize -BoldTopRow -TableName 'Journal' -TableStyle 'Medium2'
        }
        $wroteXlsx = $true
        Write-Step "Journal Excel mis à jour : $LogPath"
    } catch { Write-Warning "Écriture Excel impossible : $($_.Exception.Message)" }
}
if (-not $wroteXlsx) {
    $csv = [System.IO.Path]::ChangeExtension($LogPath, 'csv')
    $exists = Test-Path $csv
    $results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';' -Append
    Write-Step ("Journal CSV {0} : {1}" -f ($(if($exists){'complété'}else{'créé'})), $csv)
    if ($LogPath -match '\.xlsx$') { Write-Host "   (Installez le module ImportExcel pour écrire directement dans le .xlsx : Install-Module ImportExcel -Scope CurrentUser)" -ForegroundColor DarkGray }
}

Write-Host ""
Write-Host ("[OK] {0} test(s) exécuté(s). Campagne : {1}" -f $results.Count, $RunId) -ForegroundColor Green
Write-Host "     -> Vérifiez la remontée dans l'AV et le SIEM, puis complétez les colonnes jaunes du classeur de suivi." -ForegroundColor Green
