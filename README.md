# fast-gh

一行命令，在 Linux x86_64 或 WSL 的终端里开启临时 GitHub 加速环境。

## 用法

```sh
curl -fsSL https://gh.akkio.cc/bootstrap | sh
```

进入后照常使用 `curl`、`wget` 或 HTTPS Git，原链接不用改。输入 `exit` 返回原来的终端。

## 原理

fast-gh 在本机启动一个代理，只给当前会话设置代理环境变量。GitHub 请求走远端代理，其他请求从本机直连，不修改系统代理。
