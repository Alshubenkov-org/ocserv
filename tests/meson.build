test_inc = [top_inc, src_inc, src_build_inc, common_inc]

test_base_deps = [common_dep, ccan_dep, nettle_dep, talloc_dep, llhttp_dep, protobuf_dep, ipc_dep]

# Tests run with cwd = build tests/ dir; source paths in configs use @SRCDIR@
test_workdir = meson.current_build_dir()

test_env = environment()
test_env.set('srcdir',       meson.current_source_dir())
test_env.set('top_builddir', meson.build_root())
test_env.set('builddir',     meson.current_build_dir())
test_env.set('LSAN_OPTIONS', 'suppressions=' + meson.current_source_dir() / 'asan.supp')
test_env.set('SERV',         meson.build_root() / 'src' / 'ocserv')
test_env.set('OCCTL',        meson.build_root() / 'src' / 'occtl' / 'occtl')
test_env.set('OCPASSWD',     meson.build_root() / 'src' / 'ocpasswd' / 'ocpasswd')

# --------------------------------------------------------------------------
# Generate raddb directory in the build tree
# radiusd.conf is generated from radiusd.conf.in with RADIUS_LIBDIR substituted.
# All other static files are copied so radiusd -d <raddb_build_dir> works.
# The subdir() call below outputs files into build/tests/data/raddb/.
# --------------------------------------------------------------------------

raddb_build_dir = meson.current_build_dir() / 'data' / 'raddb'
test_env.set('RADDB_DIR', raddb_build_dir)
subdir('data/raddb')

radiusclient_build_dir = meson.current_build_dir() / 'data' / 'radiusclient'
test_env.set('RADIUSCLIENT_DIR', radiusclient_build_dir)
subdir('data/radiusclient')

# --------------------------------------------------------------------------
# C unit tests
# --------------------------------------------------------------------------

unit_tests = {
  'ipc-frame': {'src': ['ipc-frame.c'], 'args': [], 'timeout': 30},
  'str-test':       {'src': ['str-test.c'],      'args': [], 'timeout': 30},
  'str-test2':      {'src': ['str-test2.c'],     'args': [], 'timeout': 30},
  'kkdcp-parsing':  {'src': ['kkdcp-parsing.c'], 'args': [], 'timeout': 30},
  'json-escape':    {'src': ['json-escape.c'],   'args': [], 'timeout': 30},
  'ban-ips':        {'src': ['ban-ips.c'],        'args': ['-DUNDER_TEST'], 'timeout': 120},
  'port-parsing':   {'src': ['port-parsing.c'],  'args': ['-DUNDER_TEST'], 'timeout': 30},
  'human_addr':     {'src': ['human_addr.c'],    'args': ['-DUNDER_TEST'], 'timeout': 30},
  'valid-hostname': {'src': ['valid-hostname.c'], 'args': [], 'timeout': 30},
  'url-escape':     {'src': ['url-escape.c'],    'args': ['-DUNDER_TEST'], 'timeout': 30},
  'html-escape':    {'src': ['html-escape.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'ipv4-prefix':    {'src': ['ipv4-prefix.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'ipv6-prefix':    {'src': ['ipv6-prefix.c'],   'args': ['-DUNDER_TEST'], 'timeout': 30},
  'proxyproto-v1':  {'src': ['proxyproto-v1.c'], 'args': [], 'timeout': 30},
  'proxyproto-v2':  {'src': ['proxyproto-v2.c'], 'args': [], 'timeout': 30},
  'route-sanity-check': {'src': ['route-sanity-check.c'], 'args': ['-DUNDER_TEST'], 'timeout': 30},
  'sec-mod-instance': {'src': ['sec-mod-instance.c'], 'args': [], 'timeout': 30},
  'lzs-diff':       {'src': ['lzs-diff.c', 'lzs-ref.c', '../src/lzs.c'], 'args': [], 'timeout': 300},
  'lzs-order':      {'src': ['lzs-order.c', '../src/lzs.c'], 'args': [], 'timeout': 30},
}

foreach name, cfg : unit_tests
  exe = executable(name, cfg['src'],
    c_args: cfg['args'],
    dependencies: test_base_deps,
    include_directories: test_inc,
  )
  test(name, exe, env: test_env, workdir: test_workdir, timeout: cfg['timeout'])
endforeach

# geo-lookup: occtl's location lookup against databases generated from
# geo-*.json instead of the system ones, whose contents vary
python3 = find_program('python3', required: false)
if maxmind_dep.found() and python3.found()
  geo_dbs = []
  foreach db : ['country', 'city']
    geo_dbs += custom_target('geo-' + db + '.mmdb',
      input: ['mkmmdb.py', 'geo-' + db + '.json'],
      output: 'geo-' + db + '.mmdb',
      command: [python3, '@INPUT@', '@OUTPUT@'],
      # CI runs meson test --no-rebuild, which skips the test's depends
      build_by_default: true,
    )
  endforeach
  geo_lookup_exe = executable('geo-lookup',
    ['geo-lookup.c', files('../src/occtl/maxmind.c')],
    c_args: [
      '-DMAXMINDDB_LOCATION_COUNTRY="' + geo_dbs[0].full_path() + '"',
      '-DMAXMINDDB_LOCATION_CITY="' + geo_dbs[1].full_path() + '"',
    ],
    dependencies: [maxmind_dep],
    include_directories: test_inc,
  )
  test('geo-lookup', geo_lookup_exe, depends: geo_dbs,
    env: test_env, workdir: test_workdir, timeout: 30)
endif

# Exercise admission correlation, replacement and session-reference ownership.
secmod_session_open = executable('secmod-session-open',
  ['secmod-session-open.c', '../src/sec-mod-auth.c', '../src/sec-mod-db.c'],
  c_args: ['-ffunction-sections'], link_args: ['-Wl,--gc-sections'],
  dependencies: test_base_deps + [gnutls_dep, libev_dep, pcl_dep, gssapi_dep],
  include_directories: test_inc,
)
test('secmod-session-open', secmod_session_open, env: test_env, timeout: 30)

# Drive main's real admission and cancellation code against a paused sec-mod.
main_open_pressure = executable('main-open-backpressure',
  ['main-open-backpressure.c', '../src/main-sec-mod-cmd.c', '../src/ip-util.c'],
  c_args: ['-ffunction-sections'], link_args: ['-Wl,--gc-sections'],
  dependencies: test_base_deps + [gnutls_dep, libev_dep, pcl_dep, gssapi_dep],
  include_directories: test_inc,
)
test('main-open-backpressure', main_open_pressure, env: test_env, timeout: 10)

# Exercise both persistent main channels in the production sec-mod event loop.
# Fill the production queue while a large first frame blocks the socket.
secmod_main_backpressure = executable('secmod-main-backpressure',
  ['secmod-main-backpressure.c', '../src/sec-mod-ipc.c', '../src/gnulib/cloexec.c'],
  dependencies: test_base_deps + [gnutls_dep, libev_dep, pcl_dep, gssapi_dep],
  include_directories: test_inc,
)
test('secmod-main-backpressure', secmod_main_backpressure, env: test_env, timeout: 30)
# Complete two previously accepted opens while main cannot drain their replies.
test('secmod-main-pending-replies', secmod_main_backpressure, args: ['--pending'],
  env: test_env, timeout: 30)
# A refused open must not hide the cancellation that frees a Start credit.
test('secmod-main-open-ceiling', secmod_main_backpressure, args: ['--ceiling'],
  env: test_env, timeout: 30)

# Hold main's reads until every ordinary and reserved slot is occupied.
test('secmod-main-full-queue', secmod_main_backpressure, args: ['--full-queue'],
  env: test_env, timeout: 30)

# Only this executable intercepts accept(). Never exhaust the host's file table.
if cc.has_link_argument('-Wl,--wrap=accept')
  secmod_accept = executable('secmod-accept',
    ['secmod-accept.c', '../src/sec-mod-ipc.c', '../src/gnulib/cloexec.c'],
    link_args: ['-Wl,--wrap=accept'],
    dependencies: test_base_deps + [gnutls_dep, libev_dep, pcl_dep, gssapi_dep],
    include_directories: test_inc,
  )
  # The sustained case leaves the soft limit lowered between callbacks.
  foreach fault : ['emfile', 'emfile-sustained', 'enfile', 'shutdown']
    test('secmod-accept-' + fault, secmod_accept, args: [fault],
      env: test_env, timeout: 15)
  endforeach
endif

# Both the wrapper-based TCP tests and the FreeRADIUS dictionary tests
# use the public backend to inspect the initialized radcli dictionary.
if radcli_dep.found()
  radius_async_connect = executable('radius-async-connect',
    ['radius-async-connect.c', '../src/acct/radius.c', '../src/auth/radius.c', '../src/auth/common.c', '../src/radius-async.c'],
    dependencies: test_base_deps + [gnutls_dep, libev_dep, radcli_dep, radcli2_dep],
    include_directories: test_inc,
  )
  test_env.set('RADIUS_ASYNC_CONNECT', radius_async_connect.full_path())
endif

# Peers exercise real radcli/GnuTLS state machines inside the standard
# socket-wrapper sandbox, without binding a host network interface.
if radcli_dep.found() and have_cwrap
  radius_transport = executable('radius-transport',
    ['radius-transport.c', '../src/radius-async.c'],
    dependencies: test_base_deps + [gnutls_dep, libev_dep, radcli_dep, radcli2_dep],
    include_directories: test_inc,
  )
  foreach transport : ['udp', 'tcp', 'tls', 'dtls']
    foreach behavior : ['reply', 'silent', 'shutdown']
      test('radius-' + transport + '-' + behavior, find_program('radius-transport-run'),
        args: [radius_transport.full_path(), transport, behavior],
        depends: radius_transport, env: test_env,
        workdir: test_workdir, timeout: 20)
    endforeach
  endforeach
endif

# config-inherit: exercises vhost config inheritance (#705).
# Textually includes config.c and its dependencies so that the static
# parse_cfg_file() is accessible from the test.  Requires gnutls (for
# gnutls_idna_map / gnutls_check_version called from config.c) and inih
# (for ini_parse).
config_inherit_exe = executable('config-inherit', 'config-inherit.c',
  c_args: ['-DOCSERV_WORKER_PROCESS'],
  dependencies: test_base_deps + [gnutls_dep, inih_dep, ipc_dep, pcl_dep,
                                radcli_dep, radcli2_dep],
  include_directories: test_inc,
)
test('config-inherit', config_inherit_exe,
  env: test_env, workdir: test_workdir, timeout: 30)

# pam-guard-page: verifies that the PROT_NONE guard page beneath the PCL
# coroutine stack converts a stack overflow into a crash (#619, #657).
# Linux only; returns 77 (skip) on other platforms.
if pam_dep.found()
  pam_guard_page_exe = executable('pam-guard-page', 'pam-guard-page.c',
    dependencies: test_base_deps + [pcl_dep],
    include_directories: test_inc,
  )
  test('pam-guard-page', pam_guard_page_exe,
    env: test_env, workdir: test_workdir, timeout: 30)
endif

# gen_oidc_test_data (only when OIDC enabled)
if oidc_enabled
  gen_oidc_exe = executable('gen_oidc_test_data', 'generate_oidc_test_data.c',
    dependencies: test_base_deps + [cjose_dep, jansson_dep],
    include_directories: test_inc,
  )
  # stands in for a client of the external browser mode
  executable('oidc-strap-client', 'oidc-strap-client.c',
    dependencies: test_base_deps + [gnutls_dep],
    include_directories: test_inc,
  )
endif

# --------------------------------------------------------------------------
# Shell script tests – always run
# --------------------------------------------------------------------------

always_scripts = [
  'ocpasswd-test',
  'test-owasp-headers',
  'test-replay',
  'test-fw-normalize-route',
  'test-http-limits',
  'test-http-smuggling',
  'test-cookie-sid-overflow',
  'test-select-group-length-warning',
  'test-vhost-name-length',
  'test-vhost-select-group',
  'test-occtl-local',
]

foreach s : always_scripts
  test(s, find_program(s),
    env:     test_env,
    timeout: 120,
    workdir: test_workdir,
  )
endforeach

if python3.found()
  test('test-log-sensitive', python3,
    args:    [files('test-log-sensitive.py')],
    env:     test_env,
    timeout: 60,
    workdir: test_workdir,
  )
endif

# --------------------------------------------------------------------------
# Doc build regression tests – only meaningful when ronn(-ng) generates the
# manpage (see doc/meson.build)
# --------------------------------------------------------------------------

if ronn.found()
  test('test-manpage-configfile', find_program('test-manpage-configfile'),
    args:    [ocserv8_manpage.full_path()],
    depends: [ocserv8_manpage],
    env:     test_env,
    timeout: 30,
    workdir: test_workdir,
  )
endif

# --------------------------------------------------------------------------
# Shell script tests – require cwrap
# --------------------------------------------------------------------------

if have_cwrap
  # syslog-shim: LD_PRELOAD library used by test-syslog-facility to intercept
  # openlog(3) and record the facility argument without a real syslog daemon.
  syslog_shim = shared_library('syslog-shim', 'syslog-shim.c',
    dependencies: [meson.get_compiler('c').find_library('dl', required: false)],
    install: false,
  )
  test_env.set('SYSLOG_SHIM', syslog_shim.full_path())

  cwrap_scripts = [
    'test-pass', 'test-profile-name', 'test-pass-cert', 'test-pass-cert-rfc822name',
    'test-cert', 'test-group-pass', 'test-pass-group-cert',
    'test-pass-group-cert-no-pass', 'test-sighup',
    'test-enc-key', 'test-sighup-key-change',
    'test-san-cert', 'test-pass-opt-cert',
    'test-cert-opt-pass',
    'haproxy-auth', 'test-maintenance', 'resumption',
    'test-group-name', 'flowcontrol', 'banner', 'invalid-configs',
    'test-config-dropins',
    'haproxy-proxyproto', 'haproxy-proxyproto-v1',
    'drain-server', 'drain-server-fail',
    'test-ignore-querystring-of-post',
    'test-group-cert', 'test-group-cert-autoselect',
    'test-fork', 'test-pass-svc', 'test-cert-svc',
    'test-secmod-kill', 'test-syslog-facility',
  ]

  if have_cwrap_all
    cwrap_scripts += ['test-vhost']
  endif

  if radcli_dep.found()
    secmod_async_ipc = executable('secmod-async-ipc', 'secmod-async-ipc.c',
      dependencies: test_base_deps + [gnutls_dep],
      include_directories: test_inc,
    )
    test_env.set('SECMOD_ASYNC_IPC', secmod_async_ipc.full_path())
    radius_async_limit = executable('radius-async-limit',
      ['radius-async-limit.c', '../src/radius-async.c'],
      dependencies: test_base_deps + [gnutls_dep, libev_dep,
                                     radcli_dep, radcli2_dep],
      include_directories: test_inc,
    )
    test_env.set('RADIUS_ASYNC_LIMIT', radius_async_limit.full_path())
    radius_acct_async = executable('radius-acct-async',
      ['radius-acct-async.c', '../src/acct/radius.c', '../src/radius-async.c'],
      dependencies: test_base_deps + [gnutls_dep, libev_dep, radcli_dep, radcli2_dep],
      include_directories: test_inc,
    )
    test_env.set('RADIUS_ACCT_ASYNC', radius_acct_async.full_path())
    # Cover a regular Stop whose TCP connection is still being established.
    test('radius-stop-before-shutdown', find_program('radius-async'),
      args: ['--close-first'], env: test_env, timeout: 15, workdir: test_workdir)
    # An unacknowledged ordinary UDP Stop also uses exactly one attempt.
    test('radius-stop-oneshot', find_program('radius-async'),
      args: ['--oneshot'], env: test_env, timeout: 15, workdir: test_workdir)
    # Select a single protocol scenario per process and per server.
    test('radius-async', find_program('radius-async'),
      args: ['--case', 'out-of-order'], env: test_env, timeout: 45, workdir: test_workdir)
    foreach mode : ['reject', 'service-type', 'cancel', 'timeout', 'realm', 'challenge',
                    'start-held', 'start-cancel', 'start-timeout', 'start-expired']
      test('radius-async-' + mode, find_program('radius-async'),
        args: ['--case', mode], env: test_env, timeout: 90, workdir: test_workdir)
    endforeach
    # Isolate native backend tests from each other and from the IPC fixture.
    foreach mode : ['ipc', 'limit', 'acct', 'counters', 'tcp', 'builtin']
      test('radius-async-' + mode, find_program('radius-async'),
        args: ['--' + mode], env: test_env, timeout: 45, workdir: test_workdir)
    endforeach
    # Retain failed authentication deltas until main can accept another report.
    test('radius-stats-backpressure', find_program('radius-async'),
      args: ['--stats'], env: test_env, timeout: 90, workdir: test_workdir)
    # Exercise loss of the servers file both at startup and after a login.
    foreach mode : ['removed', 'restore']
      test('radius-secret-' + mode, find_program('radius-async'),
        args: ['--secret', mode], env: test_env, timeout: 45, workdir: test_workdir)
    endforeach
    # Cross a successful admission reply with the loss of its CONNECT worker.
    test('radius-late-open', find_program('radius-async'), args: ['--late-open'],
      env: test_env, timeout: 45, workdir: test_workdir)
    # Both peers use the existing wrapper fixture: one withholds Stop
    # responses, the other confirms that successful drain finishes early.
    foreach response : ['silent', 'answer']
      test('radius-shutdown-' + response, find_program('radius-async'),
        args: ['--shutdown', response],
        env: test_env,
        timeout: 30,
        workdir: test_workdir,
      )
    endforeach
  endif

  foreach s : cwrap_scripts
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach

  # gssapi tests are expected to fail on Ubuntu22 (openssl doesn't support md4)
  # https://bugs.launchpad.net/ubuntu/+source/gss-ntlmssp/+bug/1995915
  foreach s : ['test-gssapi', 'test-gssapi-opt-pass', 'test-gssapi-opt-cert']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
      suite:   'gssapi',
    )
  endforeach

  if have_cwrap_pam
    # Detection module for the pam_auth_deinit coroutine-safety test (#657).
    pam_abort_mod = shared_module('pam_abort_test', 'pam-abort-mod.c',
      dependencies: [pam_dep],
      name_prefix:  '',
      install:      false,
    )

    # Generate PAM test data files from templates into builddir/data/pam/
    # common.sh expects: ${builddir}/data/pam/{nss-passwd,nss-group,ocserv}
    pam_conf = configuration_data({
      'ROOTUID':       run_command('id', '-u', check: true).stdout().strip(),
      'ROOTGID':       run_command('id', '-g', check: true).stdout().strip(),
      'PAMWRAPDIR':    cwrap_pam_dep.get_variable(pkgconfig: 'modules',
                                                  default_value: '/usr/lib/pam_wrapper'),
      'PAM_ABORT_MOD': pam_abort_mod.full_path(),
    })
    subdir('data/pam')

    foreach s : ['test-pam', 'test-pam-noauth']
      test(s, find_program(s),
        env:     test_env,
        timeout: 180,
        workdir: test_workdir,
      )
    endforeach

    test('test-pam-abort', find_program('test-pam-abort'),
      env:     test_env,
      timeout: 90,
      workdir: test_workdir,
    )

    if get_option('kerberos-tests')
      test('kerberos', find_program('kerberos'),
        env:     test_env,
        timeout: 300,
        workdir: test_workdir,
      )
    endif
  endif

  if oath_dep.found()
    foreach s : ['test-otp-cert', 'test-otp']
      test(s, find_program(s),
        env:     test_env,
        timeout: 180,
        workdir: test_workdir,
      )
    endforeach
  endif
endif

# new-cert tests (Ed25519, RSA-PSS) require GnuTLS >= 3.6.0
if gnutls_new_certs
  foreach s : ['server-cert-ed25519', 'server-cert-rsa-pss']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach
endif

# OIDC test
if oidc_enabled
  # gen_oidc_test_data must run before test-oidc to generate data/oidc.json and
  # the token files consumed by the test.  Use priority so meson schedules it
  # first (higher priority runs first).
  test('gen_oidc_test_data', gen_oidc_exe,
    env:          test_env,
    timeout:      30,
    workdir:      test_workdir,
    priority:     1,
  )
  test('test-oidc', find_program('test-oidc'),
    env:          test_env,
    timeout:      180,
    workdir:      test_workdir,
    priority:     0,
  )
  test('test-oidc-code-flow', find_program('test-oidc-code-flow'),
    env:          test_env,
    timeout:      180,
    workdir:      test_workdir,
    priority:     0,
  )
  test('test-oidc-routes', find_program('test-oidc-routes'),
    env:          test_env,
    timeout:      60,
    workdir:      test_workdir,
    priority:     0,
  )
endif

# tun tests (require /dev/net/tun)
if get_option('tun-tests')
  foreach s : ['no-route-default', 'no-route-group', 'test-route-default',
               'test-fw-env-routes', 'test-legacy-dtls-ciphers']
    test(s, find_program(s),
      env:     test_env,
      timeout: 180,
      workdir: test_workdir,
    )
  endforeach
endif

if have_cwrap_pam
  subdir('data/pam-acct')
endif

# --------------------------------------------------------------------------
# Shell script tests – require root / namespaces
# --------------------------------------------------------------------------

if get_option('root-tests')
  # mptcp-shim: LD_PRELOAD library used by test-listen-mptcp to make
  # openconnect connect with Multipath TCP.
  if cc.has_header_symbol('netinet/in.h', 'IPPROTO_MPTCP')
    mptcp_shim = shared_library('mptcp-shim', 'mptcp-shim.c',
      dependencies: [cc.find_library('dl', required: false)],
      install: false,
    )
    test_env.set('MPTCP_SHIM', mptcp_shim.full_path())
  endif

  foreach s : ['test-fw-script', 'fw-ocserv', 'fw-ocserv-ports-routes',
               'fw-ocserv-group-default']
    test(s, find_program(s),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
      suite:   'fw',
    )
  endforeach

  root_scripts = [
    'haproxy-connect', 'test-iroute', 'test-multi-cookie',
    'test-pass-script', 'idle-timeout', 'idle-timeout-icmpv6', 'test-year-2038',
    'test-cookie-timeout', 'test-cookie-timeout-2',
    'test-cookie-sec-mod-instance',
    'test-explicit-ip', 'test-ipv4-p2p', 'test-ipv6-p2p',
    'test-cookie-invalidation',
    'test-user-config', 'test-append-routes', 'test-ban',
    'multiple-routes', 'json', 'test-udp-listen-host',
    'test-max-same-1', 'test-vhost-udp-port-inheritance',
    'apple-ios', 'ipv6-iface', 'tun-non-ip', 'test-no-udp',
    'test-cstp-send-hang', 'test-cstp-burst', 'test-mtu-connect',
    'disconnect-user', 'disconnect-user2', 'terminate-commands',
    'ping-leases', 'test-ban-local', 'test-client-bypass-protocol',
    'ipv6-small-net', 'ipv6-lease-random', 'test-camouflage',
    'test-camouflage-norealm',
    'vhost-traffic', 'defvhost-traffic',
    'test-occtl', 'test-occtl-commands', 'no-ipv6-ocv3',
    'test-config-per-group', 'test-config-per-group-url-pass',
    'test-config-per-group-url-cert', 'test-multiple-client-ip',
    'terminate-user-multi-secmod', 'test-occtl-fd-inherit',
    'test-rekey-tls13', 'test-rekey-tls12', 'test-listen-mptcp',
    'test-listen-mptcp-fallback', 'test-listen-families',
    'test-dtls-error-fallback', 'test-dtls-port-change',
    'test-dtls-rehandshake',
  ]

  foreach s : root_scripts
    test(s, find_program(s),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endforeach

  # iperf3-heavy tests: each spawns many worker processes under load.
  # Under ASAN, concurrent execution exhausts per-process shadow memory and
  # triggers a worker-crash / reconnect storm.  Serialise them when
  # -Dserial-heavy-tests=true is set (used by the ASAN CI job).
  heavy_root_scripts = [
    'session-timeout',
    'traffic', 'bandwidth', 'lz4-compression', 'lzs-compression',
    'aes256-cipher', 'aes128-cipher',
    'oc-aes256-gcm-cipher', 'oc-aes128-gcm-cipher',
    'ac-aes128-gcm-cipher', 'ac-aes256-gcm-cipher',
    'no-dtls-cipher', 'psk-negotiate', 'psk-negotiate-match',
  ]

  _heavy_parallel = not get_option('serial-heavy-tests')
  foreach s : heavy_root_scripts
    test(s, find_program(s),
      env:         test_env,
      timeout:     300,
      workdir:     test_workdir,
      is_parallel: _heavy_parallel,
    )
  endforeach

  # PAM accounting test requires PAM support compiled in and pam_wrapper
  if have_cwrap_pam
    test('test-pass-pam-acct', find_program('test-pass-pam-acct'),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endif

  if get_option('namespaces').enabled()
    test('test-namespace-listen', find_program('test-namespace-listen'),
      env:     test_env,
      timeout: 300,
      workdir: test_workdir,
    )
  endif

  if radcli_dep.found()
    # A normal FreeRADIUS receiver reports the decoded Start and Stop.
    foreach mode : ['extra', 'stop']
      test('radius-dictionary-' + mode, find_program('radius'),
        args: ['--dictionary', mode], env: test_env, timeout: 90,
        workdir: test_workdir, depends: [raddb_chmod_stamp, radius_async_connect])
    endforeach
    # NAS checks need successful CONNECT and live interim accounting on a real TUN.
    foreach mode : ['configured', 'fallback', 'partial', 'mixed', 'proxy', 'proxy-unset',
                    'proxy-configured', 'proxy-mixed']
      test('radius-nas-' + mode, find_program('radius-async'),
        args: ['--nas', 'nas-' + mode], env: test_env, timeout: 60, workdir: test_workdir)
    endforeach
    # Use a remote client because ocserv exempts local subnets from bans.
    test('radius-timeout-ban', find_program('radius-async'),
      args: ['--timeout-ban'], env: test_env, timeout: 45, workdir: test_workdir)
    # Replace the first CONNECT while its single Accounting Start is pending.
    foreach mode : ['pending-open', 'pending-open-timeout',
                    'pending-roaming-global', 'pending-roaming-user',
                    'pending-roaming-allow']
      test('radius-' + mode, find_program('radius-async'),
        args: ['--pending-open', mode], env: test_env, timeout: 30,
        workdir: test_workdir)
    endforeach
    # The load fixture creates hundreds of workers and needs its own
    # time slot in sanitizer jobs. Only the ordinary cases need FreeRADIUS.
    test('radius-load', find_program('radius-load'),
      env: test_env, timeout: 300, workdir: test_workdir,
      is_parallel: _heavy_parallel)
    foreach s : ['radius', 'radius-group', 'radius-multi-group',
                 'radius-multi-group-comma', 'radius-otp', 'radius-config',
                 'radius-ipv6-prefix', 'radius-reconnect-acct']
      test(s, find_program(s),
        env:     test_env,
        timeout: 300,
        workdir: test_workdir,
        depends: [raddb_chmod_stamp],
      )
    endforeach
  endif

  test('test-script-multi-user', find_program('test-script-multi-user'),
    env:     test_env,
    timeout: 300,
    workdir: test_workdir,
  )
endif
