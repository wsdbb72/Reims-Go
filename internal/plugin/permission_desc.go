package plugin

import (
	"fmt"
	"strings"
)

func describePermission(perm string) (LocalizedText, LocalizedText) {
	if strings.HasPrefix(perm, "net:") {
		host := strings.TrimPrefix(perm, "net:")
		return LocalizedText{
			ZhCN: "访问指定网络主机",
			EnUS: "Access declared network host",
		}, LocalizedText{
			ZhCN: fmt.Sprintf("允许向 %s 发起网络请求。", host),
			EnUS: fmt.Sprintf("Allows outbound network requests to %s.", host),
		}
	}
	switch perm {
	case "ui:script":
		return LocalizedText{ZhCN: "运行交互主题脚本", EnUS: "Run interactive theme script"},
			LocalizedText{
				ZhCN: "在主窗口前端环境中运行交互脚本并访问界面 DOM（非隔离沙盒），启用前务必核对来源与脚本哈希。",
				EnUS: "Runs frontend JavaScript in the main window with DOM access (not an isolated sandbox); verify publisher and script hash before enabling.",
			}
	case "driver:vm":
		return LocalizedText{ZhCN: "提供虚拟机客体驱动", EnUS: "Provide VM guest driver"},
			LocalizedText{ZhCN: "创建、配置并驱动新的虚拟机客体类型。", EnUS: "Creates, configures, and drives guest virtual machine lifecycles."}
	case "runtime:provider":
		return LocalizedText{ZhCN: "提供运行时类型", EnUS: "Provide runtime engine"},
			LocalizedText{ZhCN: "向宿主注册新的虚拟化运行时后端。", EnUS: "Registers an additional virtualization runtime backend."}
	case "process:spawn":
		return LocalizedText{ZhCN: "请求启动宿主进程", EnUS: "Spawn managed host processes"},
			LocalizedText{ZhCN: "通过宿主代理启动外部虚拟化进程。", EnUS: "Requests the host broker to launch external VM processes."}
	case "vm:control":
		return LocalizedText{ZhCN: "控制虚拟机启停", EnUS: "Control VM power state"},
			LocalizedText{ZhCN: "可以启动、停止或重启你的虚拟机。", EnUS: "Can start, stop, or reboot your virtual machines."}
	case "vm:screen":
		return LocalizedText{ZhCN: "读取虚拟机屏幕", EnUS: "Read VM screen"},
			LocalizedText{ZhCN: "可截取运行中虚拟机的屏幕内容。", EnUS: "Can capture the screen of a running virtual machine."}
	case "qmp:write":
		return LocalizedText{ZhCN: "向 QEMU 发送写命令", EnUS: "Send QEMU QMP write commands"},
			LocalizedText{ZhCN: "可向运行中的 QEMU 虚拟机发送控制指令。", EnUS: "Can send mutating control commands to running QEMU VMs."}
	case "fs:vm_dir":
		return LocalizedText{ZhCN: "读写虚拟机目录", EnUS: "Read/write VM directory"},
			LocalizedText{ZhCN: "可访问虚拟机配置与磁盘所在目录。", EnUS: "Can access VM configuration and disk directories."}
	case "fs:shared":
		return LocalizedText{ZhCN: "访问共享目录", EnUS: "Access shared folder"},
			LocalizedText{ZhCN: "可访问宿主机与虚拟机之间的共享文件夹。", EnUS: "Can access host-guest shared directories."}
	case "fs:pick":
		return LocalizedText{ZhCN: "读写用户选定的文件", EnUS: "Read/write user-picked files"},
			LocalizedText{ZhCN: "通过系统文件选择框读取或保存你明确指定的文件。", EnUS: "Reads or writes only the specific files you choose in a native file dialog."}
	case "host:clipboard":
		return LocalizedText{ZhCN: "读取或写入系统剪贴板", EnUS: "Read/write host clipboard"},
			LocalizedText{ZhCN: "可读取或修改你的 Windows 系统剪贴板内容。", EnUS: "Can read or modify your Windows clipboard contents."}
	case "vm:intent":
		return LocalizedText{ZhCN: "参与虚拟机启动参数", EnUS: "Participate in VM launch intent"},
			LocalizedText{ZhCN: "在虚拟机启动前声明受控的设备或启动参数建议。", EnUS: "Contributes governed launch arguments before VM startup."}
	case "runtime:source":
		return LocalizedText{ZhCN: "添加运行时下载源", EnUS: "Add runtime download source"},
			LocalizedText{ZhCN: "为便携运行时提供额外镜像或索引地址。", EnUS: "Adds an extra mirror or index source for portable runtimes."}
	case "ui:slot":
		return LocalizedText{ZhCN: "扩展界面插槽", EnUS: "Extend UI slots"},
			LocalizedText{ZhCN: "在宿主声明的工具栏、卡片或设置槽位添加入口。", EnUS: "Adds controls to host-declared toolbar, card, or settings slots."}
	case "input:filter":
		return LocalizedText{ZhCN: "过滤虚拟机输入事件", EnUS: "Filter VM input events"},
			LocalizedText{ZhCN: "在虚拟机窗口前台时拦截或变换键鼠输入（如滚轮方向）。", EnUS: "Transforms mouse/keyboard input while a VM window is focused."}
	case "vm:read":
		return LocalizedText{ZhCN: "读取虚拟机状态", EnUS: "Read VM status"},
			LocalizedText{ZhCN: "仅读取虚拟机列表与运行状态，不修改配置。", EnUS: "Reads VM list and runtime status without making changes."}
	case "ui:notify":
		return LocalizedText{ZhCN: "发送界面通知", EnUS: "Show UI notifications"},
			LocalizedText{ZhCN: "向用户展示状态提示或通知消息。", EnUS: "Displays informational notifications to the user."}
	case "task:progress":
		return LocalizedText{ZhCN: "回报后台任务进度", EnUS: "Report task progress"},
			LocalizedText{ZhCN: "在任务栏展示当前插件操作的进度。", EnUS: "Reports long-running operation progress in the host UI."}
	case "fs:plugin_data":
		return LocalizedText{ZhCN: "读写插件私有数据", EnUS: "Read/write private plugin data"},
			LocalizedText{ZhCN: "仅在插件独立数据目录内保存配置与缓存。", EnUS: "Stores settings and cache strictly inside the plugin's own data folder."}
	case "log:read":
		return LocalizedText{ZhCN: "读取脱敏日志", EnUS: "Read redacted logs"},
			LocalizedText{ZhCN: "读取经过敏感信息脱敏的虚拟机运行日志。", EnUS: "Reads VM runtime logs after sensitive field redaction."}
	default:
		return LocalizedText{ZhCN: perm, EnUS: perm},
			LocalizedText{ZhCN: "声明权限：" + perm, EnUS: "Declared permission: " + perm}
	}
}
