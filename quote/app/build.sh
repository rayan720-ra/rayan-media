# يبني مخرجات Vercel: الصفحات الثابتة ودالة الخادم
set -e
SRC="$1"; OUT="$2/.vercel/output"
F="$OUT/functions/api.func"
mkdir -p "$OUT/static/demo" "$OUT/static/unaizah" "$F"
cp "$SRC/index.html" "$OUT/static/index.html"
cp "$SRC/demo/index.html" "$OUT/static/demo/index.html"
cp "$SRC/app/page.html" "$OUT/static/unaizah/index.html"
cp "$SRC/app/index.mjs" "$F/index.mjs"
echo '{"private":true,"type":"module"}' > "$F/package.json"
(cd "$F" && npm install --omit=dev --no-audit --no-fund --ignore-scripts @vercel/blob@2)
[ -z "$SELFTEST" ] || node "$SRC/app/selftest.mjs" "$F/index.mjs"
echo '{"runtime":"nodejs22.x","handler":"index.mjs","launcherType":"Nodejs","shouldAddHelpers":false,"regions":["bom1"],"maxDuration":20}' > "$F/.vc-config.json"
cat > "$OUT/config.json" <<'J'
{"version":3,"routes":[{"src":"/(.*)","headers":{"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"strict-origin-when-cross-origin"},"continue":true},{"handle":"filesystem"}]}
J
