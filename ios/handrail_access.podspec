Pod::Spec.new do |s|
  s.name = 'handrail_access'
  s.version = '2.0.2'
  s.summary = 'Hardware approvals for Handrail Access'
  s.homepage = 'https://github.com/c0x65o/handrail-access-flutter'
  s.license = { :type => 'Proprietary' }
  s.author = 'Handrail'
  s.source = { :path => '.' }
  s.source_files = 'Classes/**/*.swift'
  s.frameworks = 'Security', 'LocalAuthentication', 'CryptoKit'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.dependency 'Flutter'
  s.platform = :ios, '14.0'
  s.swift_version = '5.0'
end
