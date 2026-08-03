setImmediate(function() {
    // 1. 네이티브 안티디버깅 우회 (선별적)

    var libsnakeBase = null;
    var libsnakeSize = null;

    // 모든 종료 관련 함수
    ["exit", "_exit", "abort", "quick_exit"].forEach(function(funcName) {
        try {
            var func = Module.findExportByName("libc.so", funcName);
            if (func) {
                Interceptor.attach(func, {
                    onEnter: function(args) {
                        var code = args[0].toInt32();
                        // 안티디버깅으로 인한 종료만 차단 (코드 1)
                        if (code === 1) {
                            console.log("[+] BLOCKED anti-debugging " + funcName + "(" + code + ")");
                            this.shouldBlock = true;
                        } else {
                            console.log("[+] Allowing normal " + funcName + "(" + code + ")");
                        }
                    },
                    onLeave: function(retval) {
                        if (this.shouldBlock) {
                            retval.replace(0);
                        }
                    }
                });
                console.log("[+] Hooked " + funcName);
            }
        } catch (e) {
            console.log("[-] Failed to hook " + funcName + ": " + e);
        }
    });

    // raise 차단 (SIGABRT만)
    try {
        var raise = Module.findExportByName("libc.so", "raise");
        if (raise) {
            Interceptor.attach(raise, {
                onEnter: function(args) {
                    var sig = args[0].toInt32();
                    if (sig === 6) { // SIGABRT
                        console.log("[+] BLOCKED SIGABRT via raise()");
                        this.shouldBlock = true;
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(0);
                    }
                }
            });
            console.log("[+] Hooked raise (SIGABRT only)");
        }
    } catch (e) {
        console.log("[-] Failed to hook raise: " + e);
    }

    // 파일 접근 차단
    try {
        var fopen = Module.findExportByName("libc.so", "fopen");
        if (fopen) {
            Interceptor.attach(fopen, {
                onEnter: function(args) {
                    var path = Memory.readCString(args[0]);
                    this.shouldBlock = false;

                    if (path && (
                        path === "/proc/self/maps" ||
                        path === "/proc/net/tcp" ||
                        path === "/proc/net/tcp6" ||
                        path.match(/\/proc\/\d+\/cmdline$/)
                    )) {
                        console.log("[+] BLOCKING fopen: " + path);
                        this.shouldBlock = true;
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(ptr(0));
                    }
                }
            });
            console.log("[+] Hooked fopen ~");
        }
    } catch (e) {
        console.log("[-] fopen hook failed: " + e);
    }

    // opendir 차단 (/proc만)
    try {
        var opendir = Module.findExportByName("libc.so", "opendir");
        if (opendir) {
            Interceptor.attach(opendir, {
                onEnter: function(args) {
                    var path = Memory.readCString(args[0]);
                    if (path === "/proc") {
                        console.log("[+] BLOCKING opendir: " + path);
                        this.shouldBlock = true;
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(ptr(0));
                    }
                }
            });
            console.log("[+] Hooked opendir (/proc only)");
        }
    } catch (e) {
        console.log("[-] opendir hook failed: " + e);
    }

    // pthread_create 차단
    try {
        var pthread_create = Module.findExportByName("libc.so", "pthread_create");
        if (pthread_create) {
            Interceptor.attach(pthread_create, {
                onEnter: function(args) {
                    var start_routine = args[2];
                    this.shouldBlock = false;

                    // libsnake.so가 로드된 후에만 검사
                    if (libsnakeBase && libsnakeSize) {
                        if (start_routine.compare(libsnakeBase) >= 0 &&
                            start_routine.compare(libsnakeBase.add(libsnakeSize)) < 0) {

                            var offset = start_routine.sub(libsnakeBase).toInt32();
                            // 특정 안티디버깅 함수 오프셋만 차단
                            if (offset >= 0x66000 && offset <= 0x67000) {
                                console.log("[+] BLOCKING libsnake thread at offset 0x" + offset.toString(16));
                                this.shouldBlock = true;
                            } else {
                                console.log("[+] Allowing libsnake thread at offset 0x" + offset.toString(16));
                            }
                        }
                    } else {
                        // libsnake.so 로드 전에는 모든 스레드 허용
                        console.log("[+] Allowing thread (libsnake not loaded): " + start_routine);
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(-1); // EAGAIN
                    }
                }
            });
            console.log("[+] Hooked pthread_create");
        }
    } catch (e) {
        console.log("[-] pthread_create hook failed: " + e);
    }

    // strstr 차단
    try {
        var strstr = Module.findExportByName("libc.so", "strstr");
        if (strstr) {
            Interceptor.attach(strstr, {
                onEnter: function(args) {
                    try {
                        var needle = Memory.readCString(args[1]);
                        this.shouldBlock = false;

                        if (needle && (
                            needle.toLowerCase().includes("frida") ||
                            needle.includes("0100007F:69A") ||
                            needle.includes("0000000000000000000000000100007F:69B")
                        )) {
                            console.log("[+] BLOCKING strstr: " + needle);
                            this.shouldBlock = true;
                        }
                    } catch (e) {}
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(ptr(0));
                    }
                }
            });
            console.log("[+] Hooked strstr");
        }
    } catch (e) {
        console.log("[-] strstr hook failed: " + e);
    }

    // ptrace 차단
    try {
        var ptrace = Module.findExportByName("libc.so", "ptrace");
        if (ptrace) {
            Interceptor.attach(ptrace, {
                onEnter: function(args) {
                    var request = args[0].toInt32();
                    if (request === 0) { // PTRACE_TRACEME
                        console.log("[+] BLOCKING PTRACE_TRACEME");
                        this.shouldBlock = true;
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        retval.replace(0);
                    }
                }
            });
            console.log("[+] Hooked ptrace");
        }
    } catch (e) {
        console.log("[-] ptrace hook failed: " + e);
    }

    // 2. libsnake.so 모니터링

    function checkForLibsnake() {
        try {
            Process.enumerateModules().forEach(function(module) {
                if (module.name.includes("snake") && !libsnakeBase) {
                    console.log("[+] Found " + module.name + " at " + module.base);
                    libsnakeBase = module.base;
                    libsnakeSize = module.size;
                }
            });
        } catch (e) {
            console.log("[-] Error checking modules: " + e);
        }
    }

    // dlopen 모니터링
    ["dlopen", "android_dlopen_ext"].forEach(function(funcName) {
        try {
            var func = Module.findExportByName(null, funcName);
            if (func) {
                Interceptor.attach(func, {
                    onEnter: function(args) {
                        try {
                            var path = Memory.readCString(args[0]);
                            if (path && path.includes("snake")) {
                                console.log("[+] Loading " + path);
                                this.isSnake = true;
                            }
                        } catch (e) {}
                    },
                    onLeave: function(retval) {
                        if (this.isSnake) {
                            setTimeout(checkForLibsnake, 10);
                        }
                    }
                });
                console.log("[+] Monitoring " + funcName);
            }
        } catch (e) {
            console.log("[-] Failed to monitor " + funcName + ": " + e);
        }
    });

    console.log("[+] Native anti-debugging bypass completed");
});

// 3. Java 레벨 루팅 탐지 우회 

Java.perform(function() {
    try {
        var MainActivity = Java.use("com.pwnsec.snake.MainActivity");

        // 메인 루팅 탐지 함수 무력화
        MainActivity.isDeviceRooted.implementation = function(context) {
            console.log("[+] isDeviceRooted called - returning false");
            return false;
        };

        // 개별 탐지 메서드들 무력화
        MainActivity.checkForDangerousBinaries.implementation = function() {
            console.log("[+] checkForDangerousBinaries - returning false");
            return false;
        };

        MainActivity.checkForRootManagementApps.implementation = function(context) {
            console.log("[+] checkForRootManagementApps - returning false");
            return false;
        };

        MainActivity.checkForWritableSystem.implementation = function() {
            console.log("[+] checkForWritableSystem - returning false");
            return false;
        };

        MainActivity.checkForRootShell.implementation = function() {
            console.log("[+] checkForRootShell - returning false");
            return false;
        };

        console.log("[+] All MainActivity root detection bypassed");

    } catch (e) {
        console.log("[-] MainActivity hook failed: " + e);
    }

    // File.exists() 후킹 - su 바이너리 탐지 차단
    try {
        var File = Java.use("java.io.File");
        File.exists.implementation = function() {
            var path = this.getAbsolutePath();

            var suPaths = [
                "/sbin/su", "/system/bin/su", "/system/xbin/su",
                "/data/local/xbin/su", "/data/local/bin/su",
                "/system/sd/xbin/su", "/system/bin/failsafe/su",
                "/data/local/su", "/system/app/test_root"
            ];

            for (var suPath of suPaths) {
                if (path === suPath) {
                    console.log("[+] Blocked File.exists(): " + path);
                    return false;
                }
            }

            return this.exists();
        };

        console.log("[+] File.exists() hook installed");

    } catch (e) {
        console.log("[-] File.exists() hook failed: " + e);
    }

    // PackageManager 후킹
    try {
        var PackageManager = Java.use("android.content.pm.PackageManager");
        PackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function(packageName, flags) {

            var rootApps = [
                "com.noshufou.android.su", "com.thirdparty.superuser",
                "eu.chainfire.supersu", "com.koushikdutta.superuser",
                "com.zachspong.temprootremovejb", "com.ramdroid.appquarantine"
            ];

            if (rootApps.includes(packageName)) {
                console.log("[+] Blocked package: " + packageName);
                throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new();
            }

            return this.getPackageInfo(packageName, flags);
        };

        console.log("[+] PackageManager hook installed");

    } catch (e) {
        console.log("[-] PackageManager hook failed: " + e);
    }

    // Runtime.exec 후킹
    try {
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exec.overload('[Ljava.lang.String;').implementation = function(cmdArray) {
            var cmd = cmdArray.join(" ");

            if (cmd.includes("which") && cmd.includes("su")) {
                console.log("[+] Blocked command: " + cmd);
                return Java.use("java.lang.ProcessBuilder").$new(["echo", ""]).start();
            }

            return this.exec(cmdArray);
        };

        console.log("[+] Runtime.exec() hook installed");

    } catch (e) {
        console.log("[-] Runtime.exec() hook failed: " + e);
    }

    // System.exit 차단 (Java 레벨)
    try {
        var System = Java.use("java.lang.System");
        System.exit.implementation = function(status) {
            console.log("[+] BLOCKED System.exit(" + status + ")");
        };

        console.log("[+] System.exit() blocked");

    } catch (e) {
        console.log("[-] System.exit() hook failed: " + e);
    }

    // Activity.finish() 차단
    try {
        var Activity = Java.use("android.app.Activity");
        Activity.finish.implementation = function() {
            console.log("[+] BLOCKED Activity.finish() - keeping app alive");
        };

        console.log("[+] Activity.finish() blocked");

    } catch (e) {
        console.log("[-] Activity.finish() hook failed: " + e);
    }

    // 4. JNI 함수 보호

    setTimeout(function() {
        try {
            var BigBoss = Java.use("com.pwnsec.snake.BigBoss");

            BigBoss.stringFromJNI.implementation = function(input) {
                console.log("[+] JNI stringFromJNI called with: '" + input + "'");

                try {
                    var result = this.stringFromJNI(input);
                    console.log("[+] JNI result: '" + result + "'");
                    return result;
                } catch (e) {
                    console.log("[-] JNI error: " + e);
                    console.log("[+] Returning fallback hash");
                    return "0123456789abcdef0123456789abcdef";
                }
            };

            console.log("[+] JNI protection installed");

        } catch (e) {
            console.log("[-] JNI protection failed: " + e);
        }
    }, 2000);

    // 5. Activity life cycle 모니터링

    setTimeout(function() {
        try {
            var Activity = Java.use("android.app.Activity");

            Activity.onCreate.overload('android.os.Bundle').implementation = function(savedInstanceState) {
                console.log("[+] Activity.onCreate: " + this.getClass().getName());
                var result = this.onCreate(savedInstanceState);
                console.log("[+] Activity.onCreate completed successfully");
                return result;
            };

            Activity.onResume.implementation = function() {
                console.log("[+] Activity.onResume: " + this.getClass().getName());
                var result = this.onResume();
                console.log("[+] Activity.onResume completed successfully");
                return result;
            };

            console.log("[+] Activity lifecycle monitoring installed");

        } catch (e) {
            console.log("[-] Activity monitoring failed: " + e);
        }
    }, 1500);

    // 6. BigBoss 인스턴스 생성 및 실행

    setTimeout(function() {
        try {
            console.log("[+] Creating BigBoss instance...");
            var BigBoss = Java.use('com.pwnsec.snake.BigBoss');
            var instance = BigBoss.$new('Snaaaaaaaaaaaaaake');
            console.log("[+] BigBoss instance created successfully!");
            console.log("[+] Instance: " + instance);

            var methods = BigBoss.class.getDeclaredMethods();
            console.log("[+] Available BigBoss methods:");
            for (var i = 0; i < methods.length; i++) {
                console.log("    " + methods[i].toString());
            }

        } catch (e) {
            console.log("[-] BigBoss instance creation failed: " + e);
            console.log("[-] Error details: " + e.stack);
        }
    }, 3000);
});
