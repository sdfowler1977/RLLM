@echo off
setlocal
set "APP_HOME=%~dp0"
if not defined JAVA_HOME (
  echo JAVA_HOME must point to JDK 17. 1>&2
  exit /b 1
)
"%JAVA_HOME%\bin\java.exe" -classpath "%APP_HOME%gradle\wrapper\gradle-wrapper.jar" org.gradle.wrapper.GradleWrapperMain %*
exit /b %errorlevel%
