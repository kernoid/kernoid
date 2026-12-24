# SPDX-License-Identifier: MIT
# The plugin's platform code for iOS and macOS with CocoaPods (Swift Package Manager: kernoid_sdk/Package.swift).
Pod::Spec.new do |s|
  s.name             = 'kernoid_sdk'
  s.version          = '0.10.0'
  s.summary          = "kernoid's login window and the Keychain, for the Flutter SDK."
  s.homepage         = 'https://kernoid.dev/flutter/'
  s.license          = { :type => 'MIT', :file => '../LICENSE' }
  s.author           = { 'kernoid' => 'https://kernoid.org' }
  s.source           = { :path => '.' }
  s.source_files     = 'kernoid_sdk/Sources/kernoid_sdk/**/*.swift'
  s.ios.dependency 'Flutter'
  s.osx.dependency 'FlutterMacOS'
  s.ios.deployment_target = '15.0'
  s.osx.deployment_target = '12.0'
  s.frameworks       = 'AuthenticationServices', 'Security'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.swift_version    = '5.0'
end
