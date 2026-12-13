#requires -Version 7.3
param(
    [string]$Sdk = ($env:ANDROID_HOME ?? $env:ANDROID_SDK_ROOT ?? "$env:USERPROFILE/AppData/Local/Android/Sdk"),
    [string]$Platform = 'android-36.1',
    [string]$BuildTools = '36.1.0'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $Sdk "build-tools/$BuildTools"
$android = Join-Path $Sdk "platforms/$Platform/android.jar"
$app = Join-Path $root 'android'
$apk = Join-Path $root 'bin/flowtunnel-debug.apk'
$keystore = Join-Path $root 'build/apk/debug.keystore'
$abis = 'arm64-v8a','x86_64'
foreach ($abi in $abis) {
    if (-not (Test-Path -LiteralPath "$root/bin/android/$abi/flowtunnel")) {
        throw "Missing native client. Run sh scripts/build-android.sh $abi in Linux or WSL."
    }
}
if (-not $env:JAVA_HOME) { throw 'Set JAVA_HOME to the JDK installation directory.' }
$exe = if ($IsWindows) { '.exe' } else { '' }
$separator = [IO.Path]::PathSeparator
$java = "$env:JAVA_HOME/bin/java$exe"
$work = New-Item -ItemType Directory -Path "$root/build/apk/$([guid]::NewGuid())"
try {
    $sources = (Get-ChildItem "$app/src" -Filter '*.java' -Recurse -File).FullName
    & "$env:JAVA_HOME/bin/javac$exe" -encoding UTF-8 -source 8 -target 8 -bootclasspath "${android}$separator$tools/core-lambda-stubs.jar" -d "$work/classes" $sources
    & "$env:JAVA_HOME/bin/jar$exe" cf "$work/classes.jar" -C "$work/classes" .
    & $java -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --min-api 28 --lib $android --output $work.FullName "$work/classes.jar"
    & "$tools/aapt2$exe" link -I $android --manifest "$app/AndroidManifest.xml" -o "$work/app.apk"

    # Package the executables as native libraries so PackageManager extracts them into nativeLibraryDir.
    $zip = [IO.Compression.ZipFile]::Open("$work/app.apk", 'Update')
    try {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$work/classes.dex", 'classes.dex') | Out-Null
        foreach ($abi in $abis) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$root/bin/android/$abi/flowtunnel", "lib/$abi/libflowtunnel.so") | Out-Null
        }
    } finally { $zip.Dispose() }
    & "$tools/zipalign$exe" 4 "$work/app.apk" "$work/aligned.apk"
    if (-not (Test-Path -LiteralPath $keystore)) {
        & "$env:JAVA_HOME/bin/keytool$exe" -genkeypair -keystore $keystore -alias androiddebugkey -storepass android -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname 'CN=Android Debug,O=Android,C=US'
    }
    & $java -jar "$tools/lib/apksigner.jar" sign --ks $keystore --ks-pass pass:android --v4-signing-enabled false --out "$work/signed.apk" "$work/aligned.apk"
    & $java -jar "$tools/lib/apksigner.jar" verify --verbose "$work/signed.apk"
    Copy-Item -LiteralPath "$work/signed.apk" -Destination $apk -Force
    Write-Output "Built $apk"
} finally {
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
