project(
  'plainroot-auth', ['c', 'cpp'],
  version: '0.2.0',
  license: 'LGPL-3.0-or-later',
  license_files: ['LICENSE', 'COPYING'],
  meson_version: '>= 1.3.0',
  default_options: ['c_std=c11', 'cpp_std=c++23', 'warning_level=3'],
)

gio = dependency('gio-2.0', method: 'pkg-config')
secret = dependency('libsecret-1', version: '>= 0.19.0', method: 'pkg-config')
net = dependency('plainroot-net', version: '>= 0.1.0', method: 'pkg-config')
public_inc = include_directories('include')
auth_library = shared_library(
  'plainroot-auth', ['src/auth.cpp', 'src/provider.cpp'],
  include_directories: public_inc,
  dependencies: [gio, secret, net],
  cpp_args: ['-fvisibility-inlines-hidden'],
  gnu_symbol_visibility: 'hidden',
  version: meson.project_version(),
  soversion: '0',
  link_args: ['-Wl,--version-script=' + (meson.current_source_dir() / 'plainroot-auth.map')],
  link_depends: files('plainroot-auth.map'),
  install: true,
)

install_headers(
  'include/plainroot/auth/auth.h',
  'include/plainroot/auth/provider.h',
  subdir: 'plainroot/auth',
)
pkg = import('pkgconfig')
pkg.generate(
  auth_library,
  description: 'Provider profiles and credential lifecycle for PlainrootDE',
  requires_private: [gio, secret, net],
)

c_test = executable('plainroot-auth-c-tests', 'tests/c_api.c',
  include_directories: public_inc,
  link_with: auth_library,
  build_by_default: get_option('build_tests'),
)
test('Auth profile C API', c_test)

python = find_program('python3', required: false)
private_bus = find_program('dbus-run-session', required: false)
if python.found() and private_bus.found()
  keyring_test = executable('plainroot-auth-keyring-client', 'tests/keyring_client.c',
    include_directories: public_inc,
    link_with: auth_library,
    build_by_default: get_option('build_tests'),
  )
  no_activation = meson.current_build_dir() / 'no-secret-service-activation'
  test('Private Secret Service credential lifecycle', private_bus,
    args: ['--', python, files('tests/keyring_fixture.py'), keyring_test],
    env: ['XDG_DATA_HOME=' + no_activation, 'XDG_DATA_DIRS=' + no_activation],
    timeout: 30,
  )
endif
