# SMS-ESP32-ML307

**V0.1.1** · ESP32-C3 双 ML307A 短信网关

使用两张 SIM 卡收发短信，在 SSH 终端查询收件箱，或通过 Bark 将新短信推送到 iPhone。上电后板子通过 SIM1 联网，无需电脑或 Wi-Fi。SSH 需要一台运行中继的服务器，Bark 由板子直接通过 HTTPS 访问。

## 适用范围

此版本面向 4 MB Flash 的 DoubleCard 硬件。SIM1 使用 UART1，TX/RX 为 GPIO 6/7。SIM2 使用 UART0，TX/RX 为 GPIO 3/4。模组控制使用 GPIO 10 和 5。不同接线或分区布局需要先适配。不要把普通 ESP32-C3 开发板当成完整的双卡网关。

- SIM1 要求中国电信本地注册、PLMN 46011、ctnet。其他运营商需要修改 main.c 中的 allowed()。
- SIM2 按 giffgaff 的 APN 和 IMS 上下文实现保护。固件检查两个自动拨号开关，条件匹配时尝试断开普通数据上下文。注册期间可能短暂激活数据，不能保证运营商零计费。其他卡需要调整 guard() 和 protect()。
- 模组应处于 PDU 模式，使用 SM 存储并开启新短信存储提示。status 可查看当前容量和模式。短信随卡保存，长短信按段占用容量，查询时自动合并。固件不自动删除，卡满可能漏收。

## 配置和构建

使用 Python 3.11 或更新版本。请在独立目录为每块板子构建，以下 IP 为文档示例。请替换成自己的中继 IPv4、SSH 外部端口和管理员 Ed25519 **公钥**。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python configure.py 192.0.2.10 ~/.ssh/id_ed25519.pub --port 2222
```

脚本首次运行生成 host.der 和 relay.key，重新运行沿用它们。keys.h 含私钥和共享密钥，known 用于校验 SSH 主机。roots.h 从 certifi 中选取公开信任根。请妥善备份凭据，禁止公开构建目录、板载镜像、原厂备份或短信数据。

按以下目录准备上游依赖，再执行 `python build.py`。

| 目录 | 所需内容 |
| --- | --- |
| esp32-2.0.17/ | [Arduino ESP32 2.0.17](https://github.com/espressif/arduino-esp32/releases/tag/2.0.17) 发布包内的 platform.txt 和 tools/sdk/esp32c3 |
| v4/riscv32-esp-elf/ | Espressif GCC 8.4.0 esp-2021r2-patch5，包含 bin/riscv32-esp-elf-gcc |
| wolfssh/ | [wolfSSH](https://github.com/wolfSSL/wolfssh) 1.6.0 源码 |
| wolfssl/ | [wolfSSL](https://github.com/wolfSSL/wolfssl) 5.9.6 源码 |

输出 board.bin 是包含部署凭据的私有应用镜像。仓库仅发布源码。

## 安装与恢复

先离线备份整片 Flash 并确认可恢复。保留原有兼容的 ESP32-C3 引导程序。使用 ESP-IDF 的 gen_esp32part.py 将 partitions.csv 转换成分区表。表位于 0x8000，应用位于 0x180000，原厂短信区域从 0x310000 开始。0x160000 和 0x161000 两个扇区用于 Bark 配置及去重，首次安装前必须确认空闲。固件通过绝对地址访问这些区域。

只有在确认上述区域可用、原厂应用不跨入保留区域、启动方式兼容且未启用安全启动或 Flash 加密时，才可按以下方式安装。将 PORT 替换为串口设备名。先写应用，最后切换分区表。

```sh
python "$IDF_PATH/components/partition_table/gen_esp32part.py" partitions.csv partitions.bin
esptool --chip esp32c3 --port PORT write-flash 0x180000 board.bin
esptool --chip esp32c3 --port PORT write-flash 0x8000 partitions.bin
```

若布局不匹配，请停止刷写。恢复时使用这块板子自己的完整备份。整片恢复会覆盖备份之后的板载配置和数据。

## 中继与远程管理

1. 将 relay.py 和仅属于该板子的 relay.key 安全地部署到 VPS。令环境变量 CREDENTIALS_DIRECTORY 指向存放 relay.key 的目录，密钥仅允许服务账号读取。可使用 systemd 的 LoadCredential 和 CAP_NET_BIND_SERVICE。
2. 用 Python 3.11+ 运行 relay.py。板子主动连接服务器 TCP 443，该端口使用专用中继协议，不能与 HTTPS 服务共用。中继只在 127.0.0.1:19638 接受管理连接。
3. 可用服务器上的 FRP TCP 代理将 127.0.0.1:19638 映射到配置时选择的外部端口。限制管理端口的来源地址。每个中继实例支持一块板和一个活动管理会话。
4. 在本地构建目录登录，核对生成的主机记录。SSH 终端提供短信命令，无通用系统 Shell。

```sh
ssh -o UserKnownHostsFile=./known -o StrictHostKeyChecking=yes -i ~/.ssh/id_ed25519 -p 2222 admin@192.0.2.10
```

| 命令 | 功能 |
| --- | --- |
| help / status | 查看帮助或设备状态 |
| latest / latest 1 / latest 2 / latest each | 全局最新、指定卡最新或各一条。当前收件箱为空时回查兼容原厂存档 |
| inbox / inbox 1 / inbox 2 | 查看当前短信，可能标为已读 |
| history / history 1 / history 2 / history count | 读取或统计兼容的原厂存档 |
| send 1 +国际号码 正文 / send 2 +国际号码 正文 | 交互输入 SEND 确认发送，可能产生费用 |
| bark bind / bark test / bark status | 绑定、测试或查看推送与两卡轮询状态 |
| bark probe / bark check / bark off | 检查 HTTPS、空密钥检查接口或解绑 |
| exit / quit | 退出管理会话 |

## 隐私与限制

Bark 默认关闭。绑定时按提示输入设备 Key。绑定成功后跳过已有短信，轮询两张卡并将新短信的发件人、时间和完整正文（包括验证码）发送给 api.day.app。同一卡槽内，按发件人、编码、8 位或 16 位拼接引用号、总段数与一小时的时间窗口匹配长短信。按序号拼接，收齐后只提交一次，成功后一起保存分段去重记录。缺段时暂停该条推送，SSH 显示已收到的内容和 [incomplete 已收段数/总段数]。如果一直缺段、超过匹配窗口或卡内空间不足，可能无法推送。超长通知受服务载荷限制，可通过 SSH 查看完整正文。HTTP 成功仅表示服务接受请求。网络异常可能造成重复或延迟。Bark 配置以明文保存在板载闪存，转交设备前请解绑并清除私有数据和固件凭据。

## 许可证

项目源码使用 GPL-3.0-only，见 LICENSE。外部依赖由各自上游提供，遵循各自许可证。
