# ACL

![C++](https://img.shields.io/badge/C%2B%2B-17-blue.svg)
![CMake](https://img.shields.io/badge/CMake-%E2%89%A5%203.20-brightgreen.svg)
![vcpkg](https://img.shields.io/badge/deps-vcpkg-0078d4.svg)
![Utils](https://img.shields.io/badge/Utils-jyoushitou--utils-orange.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)
![Type](https://img.shields.io/badge/library-static%20%7C%20shared-informational.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

一个通用的 C++17 访问控制列表（ACL）组件：按动作名登记公开、登录、角色和权限要求，对已提供身份、角色和权限码的调用主体做纯本地判定。组件与网关、Protobuf 和 RPC 解耦，支持静态库/动态库与 CMake 包安装，可独立复用。

## 目的

- 为 WebService 提供通用的接口鉴权组件：将原 `Gateway::Acl` 从网关命令号、Protobuf `Actor` 和 user-svc 权限查询中解耦，供多个微服务复用
- 将规则匹配与权限判定独立为可构建、可安装、可测试的 CMake 组件，统一公开/登录/角色/权限的判定语义
- 同时为 ACL 组件的设计、接入方式和使用方式留档
- WebService链接：[WebService](https://github.com/jyoushitou/WebService)

## 特性

- **通用规则引擎**：动作名是任意字符串，可以是命令名、HTTP 路由、业务动作等；与命令号、Protobuf 无关。
- **多种要求**：公开访问、仅需登录、任意/全部角色、任意/全部权限码；角色与权限两个维度可以组合。
- **默认拒绝**：动作没有登记规则时返回 `Forbidden`；`addRule` 对同名动作覆盖旧规则，另提供 `removeRule`、`hasRule`、`clear`。
- **纯判定实现**：权限获取、权限缓存、账号状态和数据范围由调用方处理，ACL 只判断传入的 `Subject`，不产生 RPC。
- **C++17、无第三方协议依赖**：支持 MSVC / GCC / Clang，支持静态库和动态库。
- **CMake 组件**：支持 `install` + `find_package(jyoushitou-acl CONFIG REQUIRED)`，导入目标为 `jyoushitou::Acl`。
- **接入 vcpkg 的 jyoushitou-utils**：通过 `find_package(jyoushitou-utils CONFIG REQUIRED)` 复用 `jyoushitou::Utils`；示例使用其 `Utils::init()`、`outMsg/outErr` 统一输出，核心在 Debug 构建通过 `UTILS_DEBUG_LOG` 输出规则变更与拒绝诊断。
- **示例与黑盒测试**：`example/` 演示规则表与 21 个场景，`test/test_acl.py` 通过 `acl_example` 输出校验判定结果，并注册到 CTest。

## 与原 Gateway 版本的区别

| 原 `Gateway::Acl` | 新 `acl::Acl` |
| --- | --- |
| `int command` 查规则 | `std::string_view action` 查规则 |
| `tzb::common::v1::Actor` Protobuf 主体 | 调用方填充 `acl::Subject`（`id`、`authenticated`、`roles`、`permissions`） |
| `AclResult` 含登录、锁定、停用、删除、权限服务不可用等状态 | `Decision` 只保留 `Allow` / `Unauthenticated` / `Forbidden` |
| 内部向 user-svc 取权限并缓存、处理 `perm_ver` | 不负责获取/缓存权限；调用方先准备好 `Subject.permissions` |
| `applyScope` 写入 `Actor` 数据范围 | 不属于 ACL；由业务侧在转发前处理 |

账号锁定/停用/删除、权限集不可用、数据范围等仍属于认证或业务服务，调用方按自己的协议映射（例如：`Unauthenticated` → 401，`Forbidden` → 403，账号锁定 → 423，权限服务不可用 → 503）。

## 规则语义

`Requirement` 的字段：

| 字段 | 含义 |
| --- | --- |
| `require_authentication` | 是否要求主体已认证；`Requirement::publicAccess()` 将其设为 `false` |
| `roles` / `role_match` | 需要的角色名以及匹配方式 `AnyOf` / `AllOf` |
| `permissions` / `permission_match` | 需要的权限码以及匹配方式 `AnyOf` / `AllOf` |

判定顺序：

1. 动作没有登记规则 → `Forbidden`，原因 `no rule registered for action: <action>`。
2. `require_authentication=false` → 直接 `Allow`（公开规则不能配置角色/权限，`addRule` 会校验）。
3. 需要认证但 `subject.authenticated=false` → `Unauthenticated`；即使主体带有权限码也不会放行。
4. 同时配置角色和权限时，**两个维度都要满足**（AND）；维度内部按 `AnyOf` 或 `AllOf` 判定。
5. 名称精确匹配、区分大小写；空列表表示不限制该维度；角色不会自动展开成权限。

`Requirement::anyRole` / `allRoles` / `anyPermission` / `allPermissions` 的列表不能为空，名称不能为空字符串；`addRule` 也会校验这些条件并抛出 `std::invalid_argument`。

## 目录结构

```text
ACL/
├── CMakeLists.txt                 # 库、安装导出、示例与 CTest 配置
├── cmake/
│   └── jyoushitou-acl-config.cmake.in
├── include/
│   ├── Acl.h                      # 规则引擎接口 acl::Acl
│   ├── AclTypes.h                 # 公共类型：Decision / MatchMode 枚举，Requirement / Subject / Result 结构体
│   └── AclExport.h                # 随源码提供的导出宏头（不依赖 CMake 生成）
├── source/
│   ├── Acl.cpp                    # 规则引擎实现
│   ├── AclTypes.cpp               # 公共类型与 Requirement 工厂实现
│   └── AclDetail.h                # 内部校验辅助（不安装）
├── example/
│   ├── CMakeLists.txt
│   └── main.cpp                   # acl_example：演示 + 测试样例
├── test/
│   └── test_acl.py                # Python 3 黑盒测试
├── .gitignore
├── LICENSE
└── README.md
```

## 依赖

- C++17 编译器
- CMake 3.20+
- vcpkg 包 `jyoushitou-utils`（本机已验证 `3.0.2`），CMake 导入目标 `jyoushitou::Utils`
- Python 3.8+（仅在开启 `ACL_BUILD_TESTS` 时需要）

与同目录其他组件一致，本项目通过 vcpkg **经典模式**复用全局已安装的包：顶层配置时自动读取 `VCPKG_ROOT`（或尝试常见路径）设置 toolchain，也可以显式传入 `-DCMAKE_TOOLCHAIN_FILE=...`。项目不创建 `vcpkg.json`，避免切换到 `vcpkg_installed` 清单目录。

如果目标机器还没有该包，可从 Utils 仓库的端口安装：

```powershell
vcpkg install jyoushitou-utils:x64-windows --overlay-ports=D:\WebService_Project\Common_CPP\Utils\ports
```

## 构建与测试

```powershell
# 配置（Visual Studio 生成器必须显式选择 x64）
cmake -S . -B build -G "Visual Studio 17 2022" -A x64

# 默认构建静态库、示例和 Python 测试
cmake --build build --config Release

# 运行 CTest（内部调用 test/test_acl.py --exe <acl_example>）
ctest --test-dir build -C Release --output-on-failure
```

也可以直接运行 Python 测试：

```powershell
python test\test_acl.py --exe build\example\Release\acl_example.exe
python test\test_acl.py --exe build\example\Release\acl_example.exe -v
```

没有 `--exe` 时，脚本按 `ACL_EXAMPLE` 环境变量、仓库 `build*` / `out*` 目录自动查找 `acl_example`。测试覆盖公开访问、未登录、仅登录、角色/权限的 Any/All、角色与权限组合、大小写敏感、未登记动作默认拒绝、规则覆盖和规则移除，共 21 个场景。

动态库构建：

```powershell
cmake -S . -B build-shared -G "Visual Studio 17 2022" -A x64 -DBUILD_SHARED_LIBS=ON
cmake --build build-shared --config Release
ctest --test-dir build-shared -C Release --output-on-failure
```

Windows 下示例构建完成后会把运行所需的 `Utils.dll`（动态库配置下还包括 `Acl.dll`）复制到 `acl_example.exe` 旁边。

### CMake 选项

| 选项 | 顶层默认 | 含义 |
| --- | --- | --- |
| `ACL_BUILD_EXAMPLE` | `ON` | 构建 `acl_example` |
| `ACL_BUILD_TESTS` | `ON` | 把 Python 测试注册到 CTest；需要同时开启 `ACL_BUILD_EXAMPLE` |
| `BUILD_SHARED_LIBS` | `OFF` | `ON` 构建动态库，`OFF` 构建静态库 |

作为子项目通过 `add_subdirectory` 引入时，示例和测试默认关闭。

## 安装与下游使用

```powershell
cmake --install build --config Release --prefix .\out
```

安装内容包含 `Acl.lib`（或 `Acl.dll`）、公开头文件 `Acl.h` / `AclTypes.h` / `AclExport.h`、CMake 包配置和导出的 `jyoushitou-acl-targets.cmake`。

下游工程：

```cmake
find_package(jyoushitou-acl CONFIG REQUIRED)   # 包配置会自动 find_dependency(jyoushitou-utils)

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE jyoushitou::Acl)
```

配置下游时传入 vcpkg toolchain，并把 ACL 安装前缀加入 `CMAKE_PREFIX_PATH`：

```powershell
cmake -S my_app -B my_app\build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=D:\vcpkg\scripts\buildsystems\vcpkg.cmake `
  -DCMAKE_PREFIX_PATH=D:\WebService_Project\Common_CPP\ACL\out
```

动态库部署时，需要确保 `Acl.dll` 和 `Utils.dll` 位于可执行文件旁或 `PATH` 中。公开头文件包含 UTF-8 中文注释，导入目标会自动为 MSVC 使用方传递 `/utf-8`；如果不用 CMake 而手工编译，请自行添加该选项。

## 快速使用

```cpp
#include "Acl.h"

acl::Acl policy;
policy.addRule("health.check", acl::Requirement::publicAccess());
policy.addRule("course.edit", acl::Requirement::anyPermission({"course.edit"}));
policy.addRule("report.export", acl::Requirement::allPermissions({"report.read", "report.export"}));

// 角色与权限同时要求：两个维度都要满足
acl::Requirement refund = acl::Requirement::anyRole({"finance"});
refund.permissions = {"billing.refund"};
policy.addRule("billing.refund", refund);

acl::Subject subject;
subject.id = "u-1001";
subject.authenticated = true;
subject.roles = {"finance"};
subject.permissions = {"billing.refund"};

const acl::Result result = policy.check("billing.refund", subject);
if (!result)
{
    // result.decision == acl::Decision::Unauthenticated -> 通常返回 401
    // result.decision == acl::Decision::Forbidden       -> 通常返回 403
    // result.reason 可直接作为 Problem.detail / 日志原因
}
```

示例程序的输出协议：

```text
ACL_CASE <name>                                       --list 列出的场景名
ACL_RESULT case=<name> decision=<...> reason=<...>    --case / 全量运行结果
ACL_ERROR <message>                                   非法参数或异常（退出码非 0）
```

直接运行示例可查看全部场景：

```powershell
.\build\example\Release\acl_example.exe
.\build\example\Release\acl_example.exe --list
.\build\example\Release\acl_example.exe --case role_and_permission_allowed
.\build\example\Release\acl_example.exe --help
```

## 线程安全

- 规则配置完成后，只读的 `check` / `hasRule` 可以由多个线程并发调用。
- `addRule` / `removeRule` / `clear` 不得与其它操作并发执行；如果需要在运行时更新规则，由调用方加锁，或使用独立实例。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
