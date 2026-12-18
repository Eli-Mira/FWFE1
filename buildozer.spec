[app]
title = FreeWifiForEveryone
package.name = fwfe1
package.domain = org.xpt
source.dir = .
source.include_exts = py,png,jpg,kv,atlas
source.exclude_dirs = tests, bin, dist, build, .venv, .venv-build, .git, .github, android_src
version = 1.5.0
requirements = python3,kivy,pyjnius,charset_normalizer==3.3.2
orientation = portrait
fullscreen = 0
android.permissions = INTERNET,REQUEST_INSTALL_PACKAGES,ACCESS_FINE_LOCATION,ACCESS_COARSE_LOCATION,ACCESS_WIFI_STATE,CHANGE_WIFI_STATE,ACCESS_NETWORK_STATE,NEARBY_WIFI_DEVICES,READ_MEDIA_IMAGES,READ_EXTERNAL_STORAGE
android.api = 33
android.minapi = 24
android.archs = arm64-v8a,armeabi-v7a
android.allow_backup = True
android.gradle_dependencies = com.google.zxing:core:3.5.3
android.add_src = android_src

[buildozer]
log_level = 2
