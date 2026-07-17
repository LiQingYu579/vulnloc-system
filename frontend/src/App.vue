<template>
  <el-container class="app-shell">
    <el-header class="app-header">
      <div>
        <div class="system-name">智能代码安全分析与漏洞函数定位系统</div>
        <div class="system-subtitle">VulnLoc 1.0.0 · 正式交付版</div>
      </div>
      <el-menu mode="horizontal" :default-active="$route.path" router :ellipsis="false">
        <el-menu-item index="/dashboard">仪表盘</el-menu-item>
        <el-menu-item index="/projects">项目管理</el-menu-item>
        <el-menu-item index="/reference-pairs">参考补丁对</el-menu-item>
        <el-menu-item index="/guide">使用说明</el-menu-item>
        <el-menu-item index="/system-info">系统信息</el-menu-item>
      </el-menu>
    </el-header>
    <el-main class="app-main">
      <router-view />
    </el-main>
  </el-container>
</template>
