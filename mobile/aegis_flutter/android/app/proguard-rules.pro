# Keep ONNX Runtime Mobile JNI & reflection classes when R8/ProGuard is active
-keep class ai.onnxruntime.** { *; }
-dontwarn ai.onnxruntime.**

# Keep AEGIS-X Android native plugin and ONNX engine entrypoints
-keep class com.aegisx.aegis_flutter.** { *; }
