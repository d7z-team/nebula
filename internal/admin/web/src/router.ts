import { createRouter, createWebHashHistory } from 'vue-router'
import { busy, error, notice } from './workspace'

export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/certificates', name: 'certificates', component: () => import('./views/CertificatesView.vue') },
    { path: '/:pathMatch(.*)*', redirect: { name: 'certificates' } }
  ]
})

router.beforeEach(() => !busy.value)
router.afterEach((to, from, failure) => {
  if (failure) return
  error.value = ''
  if (!(from.query.service && !to.query.service) && (!from.query.action || to.query.action)) notice.value = ''
})
