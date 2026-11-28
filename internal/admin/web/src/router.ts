import { createRouter, createWebHashHistory } from 'vue-router'
import { busy, error, notice } from './workspace'
export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    {
      path: '/',
      alias: '/certificates',
      component: () => import('./views/CertificatesView.vue')
    },
    { path: '/:pathMatch(.*)*', redirect: '/' }
  ]
})
router.beforeEach(() => {
  if (busy.value) return false
  error.value = ''
  notice.value = ''
})
