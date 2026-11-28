// Exercise the shipped binary and UI in a real browser.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { access, mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { unzipSync, strFromU8 } from 'fflate'
import { once } from 'node:events'
import { test, expect } from '@playwright/test'

declare global {
  interface Window {
    issuedHash: Promise<string>
  }
}

test('issue, inspect, renew and revoke a member', async ({ page }) => {
  const binary = resolve(process.env.NEBULA_BIN || '../../../build/nebula')
  await access(binary).catch(() => {
    throw new Error('Build the Admin UI and binary with make build, or set NEBULA_BIN.')
  })
  const dir = await mkdtemp(join(tmpdir(), 'nebula-panel-'))
  const server = spawn(binary, ['admin', '--dir', join(dir, 'signing')], {
    stdio: ['ignore', 'ignore', 'pipe']
  })
  const exit = once(server, 'exit')
  try {
    let address: string | undefined
    for await (const line of createInterface({ input: server.stderr })) {
      if (line.startsWith('Nebula admin: ')) {
        address = line.slice('Nebula admin: '.length)
        break
      }
    }
    assert.ok(address, 'admin must print its local URL')
    const errors: string[] = []
    let downloads = 0
    page.on('download', () => downloads++)
    page.on('pageerror', (e) => {
      errors.push(e.message)
      console.error(e.message)
    })
    page.on('response', (r) => {
      if (r.status() >= 400) console.error(r.status(), new URL(r.url()).pathname)
    })
    const click = (name: string) => page.getByRole('button', { name, exact: true }).click()
    const heading = (name: string) => page.getByRole('heading', { name, exact: true }).waitFor()
    const notice = (text: string) => page.getByRole('status').filter({ hasText: text }).waitFor()
    const download = async (button: string, filename: string) => {
      const [file] = await Promise.all([page.waitForEvent('download'), click(button)])
      assert.equal(file.suggestedFilename(), filename)
      return readFile(await file.path())
    }
    const select = async (label: string, option: string) => {
      await page.locator('.n-select[aria-label="' + label + '"]').click()
      await page.locator('.n-base-select-option').getByText(option, { exact: true }).click()
    }
    async function startPair(name: string) {
      await click('添加证书')
      await page.getByText('签发部署凭据', { exact: true }).click()
      await page.getByPlaceholder('edge-01').fill(name)
      await select('凭据来源', '生成首次部署私钥')
    }
    await page.goto(address)
    await click('添加签发者')
    await select('有效期限', '365 天')
    await click('创建签发者')
    await page.getByRole('heading', { name: /root/ }).waitFor()
    await page.getByText('吊销清单', { exact: true }).click()
    await page.getByLabel('吊销名单下载地址').fill('https://pki.example/root.crl')
    await click('保存名单下载设置')
    await notice('设置已保存')
    await click('添加签发者')
    await page.locator('input[placeholder="production"]').fill('smoke')
    await page.getByLabel('成员 IPv4 网段').fill('10.13.0.1/24')
    await expect(page.getByText('网段应填写为 10.13.0.0/24。')).toBeVisible()
    await page.getByLabel('成员 IPv4 网段').fill('10.13.0.0/24')
    await page.getByLabel('成员 IPv6 网段').fill('fd13::/64')
    await click('添加任播地址池')
    await page.getByLabel('任播地址池 1', { exact: true }).fill('10.13.0.192/27')
    await click('添加下游网段')
    await page.getByLabel('下游网段 1', { exact: true }).fill('0.0.0.0/0')
    await click('创建签发者')
    await page.getByRole('heading', { name: /cluster/ }).waitFor()
    await page.getByText('部署默认值', { exact: true }).click()
    await click('添加默认入网入口')
    await page.getByRole('textbox', { name: '默认入网入口 1', exact: true }).fill('192.0.2.25:4242')
    await click('保存默认入口')
    await notice('默认入口已保存')
    await page.getByText('吊销清单', { exact: true }).click()
    await page.getByLabel('吊销名单下载地址').fill('https://pki.example/cluster.crl')
    await click('保存名单下载设置')
    await notice('设置已保存')
    await startPair('edge-01')
    await select('有效期限', '30 天')
    await click('添加证书允许任播地址')
    await page.getByLabel('证书允许任播地址 1', { exact: true }).fill('10.13.0.200')
    await page.getByText('部署设置', { exact: true }).click()
    const inherited = page.getByRole('textbox', { name: /节点静态入口（集群默认）/ })
    await expect(inherited).toHaveValue('192.0.2.25:4242')
    await expect(inherited).toHaveAttribute('readonly', '')
    await click('添加节点静态入口')
    const entry = page.getByRole('textbox', { name: '节点静态入口 1', exact: true })
    await entry.fill('192.0.2.25:04242')
    await expect(inherited).toHaveCount(0)
    await entry.fill('10.13.0.7:4242')
    await expect(page.getByText('此地址范围已保留给集群成员或任播服务。')).toBeVisible()
    await expect(page.getByRole('button', { name: '签发并预览' })).toBeDisabled()
    await entry.evaluate((el) => {
      const clipboardData = new DataTransfer()
      clipboardData.setData('text', 'tcp://[2001:db8:1111:2222:3333:4444:5555:ffff]:4243\r\nudp://192.0.2.10:4242')
      el.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData }))
    })
    await expect(page.getByRole('textbox', { name: '节点静态入口 2', exact: true })).toHaveValue('192.0.2.10:4242')
    await click('删除节点静态入口 2')
    await select('启用任播地址', '10.13.0.200')
    await page.keyboard.press('Escape')
    await click('添加集群监听')
    const provider = page.getByRole('group', { name: '向集群提供本机服务 1', exact: true })
    await select('转发协议', 'UDP')
    await select('集群监听地址', '10.13.0.200（任播）')
    await provider.getByLabel('监听端口', { exact: true }).fill('53')
    await provider.getByLabel('目标端口', { exact: true }).fill('5353')
    await click('添加宿主监听')
    const client = page.getByRole('group', { name: '从本机访问集群服务 1', exact: true })
    await expect(client.getByLabel('宿主监听地址')).toHaveValue('127.0.0.1')
    await client.getByLabel('监听端口', { exact: true }).fill('1053')
    await client.getByLabel('集群目标地址').fill('fd13::2')
    await client.getByLabel('目标端口', { exact: true }).fill('53')
    await page.getByPlaceholder('默认 1300').fill('1400')
    await page.getByText('部署设置', { exact: true }).click()
    // Hash the bytes actually delivered to fetch. Chromium may discard attachment
    // response bodies from its DevTools network cache after a download.
    await page.evaluate(() => {
      const fetch = window.fetch
      window.fetch = async (...args) => {
        const response = await fetch(...args)
        if (args[0] === '/api/members' && response.ok) {
          window.issuedHash = crypto.subtle
            .digest('SHA-256', await response.clone().arrayBuffer())
            .then((hash) => Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join(''))
        }
        return response
      }
    })
    await click('签发并预览')
    await heading('部署包预览')
    await page.locator('.monaco-editor').waitFor()
    await page.locator('.view-lines').filter({ hasText: 'mesh_to_host' }).first().waitFor()
    assert.equal(await page.getByText('-----BEGIN PRIVATE KEY-----', { exact: false }).count(), 0)
    await page.getByRole('tree', { name: '部署文件' }).getByRole('treeitem', { name: 'node.key', exact: true }).click()
    await click('显示私钥')
    await page.locator('.view-lines').filter({ hasText: 'BEGIN PRIVATE KEY' }).waitFor()
    await click('隐藏私钥')
    assert.equal(downloads, 0)
    await page.getByRole('tree', { name: '部署文件' }).getByRole('treeitem', { name: 'grant.pem', exact: true }).click()
    await page.locator('article.cert').first().waitFor()
    assert.equal(await page.locator('article.cert').count(), 2)
    const zip = await download('导出 ZIP', 'edge-01.zip')
    assert.equal(createHash('sha256').update(zip).digest('hex'), await page.evaluate(() => window.issuedHash))
    const yaml = strFromU8(unzipSync(zip)['node.yml'])
    assert.match(yaml, /mesh_to_host:[\s\S]*10\.13\.0\.200:53/)
    assert.match(yaml, /host_to_mesh:[\s\S]*\[fd13::2\]:53/)
    await click('关闭预览')
    await click('查看节点身份')
    await click('查看集群授权')
    await page.getByText('部署配置', { exact: true }).click()
    const peers = page.getByRole('group', { name: '节点静态入口' })
    await expect(peers.getByRole('textbox')).toHaveCount(2)
    await expect(entry).toBeEditable()
    await expect(inherited).toHaveValue('192.0.2.25:4242')
    await expect(inherited).not.toBeEditable()
    await expect(peers.getByRole('button', { name: /^删除/ })).toHaveCount(1)
    const detail = page.locator('.detail')
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: 720 })
      await detail.evaluate((el) => el.scrollTo(0, 0))
      await detail.hover({ position: { x: 8, y: 64 } })
      await page.mouse.wheel(0, 450)
      await expect.poll(() => detail.evaluate((el) => el.scrollTop)).toBeGreaterThan(0)
      await expect(page.getByRole('heading', { name: '证书', exact: true })).toBeInViewport()
      assert.equal(await page.evaluate(() => document.documentElement.scrollHeight), 720)
    }
    await page.setViewportSize({ width: 1280, height: 720 })
    await page.getByPlaceholder('默认 1300').fill('900')
    await expect(page.getByRole('button', { name: '保存部署配置' })).toBeDisabled()
    await page.getByPlaceholder('默认 1300').fill('1410')
    await expect(provider.getByLabel('监听端口', { exact: true })).toHaveValue('53')
    await expect(client.getByLabel('集群目标地址')).toHaveValue('fd13::2')
    await select('启用任播地址', '10.13.0.200')
    await page.keyboard.press('Escape')
    await expect(page.getByText('此监听地址已停用，请重新选择。')).toBeVisible()
    await expect(page.getByRole('button', { name: '保存部署配置' })).toBeDisabled()
    await page.locator('.n-select[aria-label="接口模式"]').click()
    await expect(page.locator('.n-base-select-option').filter({ hasText: 'Linux TUN' })).toHaveClass(/disabled/)
    await page.keyboard.press('Escape')
    await click('删除向集群提供本机服务 1')
    await click('删除从本机访问集群服务 1')
    await select('接口模式', '宿主提供的 VPN 接口')
    await click('保存部署配置')
    await notice('部署配置已保存')
    await select('接口模式', 'Linux TUN')
    await click('添加接受的远端网段')
    await page.getByRole('textbox', { name: '接受的远端网段 1' }).fill('0.0.0.0/0')
    await expect(page.getByText(/通过集群使用默认路由时，请指定独立路由表/)).toBeVisible()
    await page.getByRole('textbox', { name: 'Linux 路由表' }).fill('100')
    const sources = page.getByRole('table', { name: '已保存的吊销名单来源' })
    await expect(
      sources.getByRole('row').filter({ has: page.getByRole('button', { name: '查看 cluster 的吊销清单' }) })
    ).toContainText('https://pki.example/cluster.crl')
    await click('保存部署配置')
    await notice('部署配置已保存')
    await page.getByText('概览', { exact: true }).click()
    await click('续签授权')
    await select('有效期限', '90 天')
    await click('确认签发授权')
    await notice('授权已签发')
    await click('预览部署包')
    await heading('部署包预览')
    await expect(page.getByRole('treeitem', { name: 'node.key', exact: true })).toHaveCount(0)
    await click('关闭预览')
    await page.getByText('签发历史', { exact: true }).click()
    const history = page.getByRole('table', { name: '签发历史' })
    const previous = history.getByRole('row').filter({ hasText: '历史版本' })
    await previous.getByRole('button', { name: '吊销此版本' }).click()
    await click('确认吊销')
    await notice('完整 CRL 已保存')
    await expect(previous).toContainText('当前 CRL')
    await expect(
      history.getByRole('row').filter({ hasText: '当前版本' }).getByRole('button', { name: '吊销此版本' })
    ).toBeVisible()
    await page.setViewportSize({ width: 390, height: 820 })
    const alias = 'production-ingress-'.repeat(5) + 'east'
    await click('更多')
    await page.getByText('编辑显示名称', { exact: true }).click()
    await page.getByPlaceholder('显示名称').fill(alias)
    await click('保存名称')
    await page.getByRole('heading', { name: new RegExp(alias) }).waitFor()
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
    await click('返回证书树')
    await page.getByRole('treeitem', { name: new RegExp(alias + ' 集群授权') }).click()
    await page.getByRole('heading', { name: new RegExp(alias + '.*集群授权') }).waitFor()
    await click('更多')
    await page.getByText('吊销并移出集群', { exact: true }).click()
    await click('吊销并移出集群')
    await notice('变更已保存')
    await click('查看节点身份')
    await page.getByRole('heading', { name: new RegExp(alias + '.*节点身份') }).waitFor()
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
    await click('续签身份')
    await click('确认续签身份')
    await notice('身份已续签，有效至')
    assert.match((await download('导出身份 PEM', 'node.pem')).toString(), /BEGIN CERTIFICATE/)
    const retired = (await (await page.request.get(address + '/api/workspace')).json()).Members[0]
    await click('重新授权加入集群')
    await click('签发新授权')
    await notice('新集群授权已签发')
    await click('预览部署包')
    await heading('部署包预览')
    await click('关闭预览')
    await page.goto(address + '/#/certificates?selected=ca/cluster')
    await page.getByText('吊销清单', { exact: true }).click()
    await page.getByLabel('查询证书序列号').fill(retired.Grant.Serial)
    await notice('已列入 cluster')
    await page.getByText('已签发', { exact: true }).click()
    await page.getByRole('table', { name: '已签发证书' }).getByRole('button', { name: alias }).click()
    await page.getByRole('heading', { name: new RegExp(alias + '.*集群授权') }).waitFor()
    assert.deepEqual(errors, [])
  } finally {
    server.kill()
    await exit
    await rm(dir, { recursive: true, force: true })
  }
})
