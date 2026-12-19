#!/usr/bin/env bash
# 手动构建（无 Gradle）：aapt2 + javac + d8 + zipalign + apksigner，限堆防 OOM
set -euo pipefail
export JAVA_HOME=${JAVA_HOME:-$HOME/workspace/tools/jdk-17.0.21.1+2}
export PATH=$JAVA_HOME/bin:$PATH
SDK=$HOME/workspace/tools/android-sdk
BT=$SDK/build-tools/34.0.0
AJAR=$SDK/platforms/android-34/android.jar
ROOT=$(cd "$(dirname "$0")" && pwd)
APP=$ROOT/app
OUT=$ROOT/build
rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/aar"
# 解 AAR
cd "$OUT/aar" && unzip -q "$APP/libs/hev-socks5-tunnel.aar"
# 资源链接
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$AJAR" --manifest "$APP/src/main/AndroidManifest.xml" \
  --min-sdk-version 26 --target-sdk-version 34 --version-code 5 --version-name 0.1.4
# 编译 Java（限堆）
find "$APP/src/main/java" -name '*.java' > "$OUT/sources.txt"
javac -J-Xmx512m -encoding UTF-8 --release 8 -g:none -cp "$AJAR:$OUT/aar/classes.jar" \
  -d "$OUT/classes" @"$OUT/sources.txt"
# dex
"$BT/d8" --lib "$AJAR" --min-api 26 --output "$OUT/dex" $(find "$OUT/classes" -name '*.class') "$OUT/aar/classes.jar"
# 组包
cd "$OUT"
cp unsigned.apk pkg.apk
zip -q pkg.apk -j dex/classes.dex
mkdir -p assets lib/arm64-v8a
cp "$APP/src/main/assets/kcp-core" assets/kcp-core
cp "$APP/src/main/assets/start-core.sh" assets/start-core.sh
cp "$OUT/aar/jni/arm64-v8a/libhev-socks5-tunnel.so" lib/arm64-v8a/
zip -q pkg.apk assets/start-core.sh
zip -q -0 pkg.apk assets/kcp-core lib/arm64-v8a/libhev-socks5-tunnel.so
"$BT/zipalign" -f 4 pkg.apk aligned.apk
# debug 签名
KS=$ROOT/debug.keystore
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias debug \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=KCP FakeTCP Debug" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$ROOT/kcp-faketcp-debug.apk" aligned.apk
"$BT/apksigner" verify --verbose "$ROOT/kcp-faketcp-debug.apk" | head -3
"$BT/aapt2" dump badging "$ROOT/kcp-faketcp-debug.apk" | head -5
unzip -l "$ROOT/kcp-faketcp-debug.apk"
ls -lh "$ROOT/kcp-faketcp-debug.apk"
