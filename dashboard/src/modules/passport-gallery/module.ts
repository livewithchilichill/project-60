import { readCapabilities } from '../../authorization.ts';
import type { DashboardModuleDefinition } from '../../dashboard-module.ts';
import { createPassportAdminTransport } from '../../passport-admin-transport.ts';

export const GALLERY_PATH = '/api/admin/passport/gallery';
export const passportGalleryModule: DashboardModuleDefinition = {
  id: 'passport-gallery', scope: 'platform', group: 'Passport', number: '14',
  label: '登录页相册', english: 'LOGIN GALLERY', description: '管理 Passport 登录页展示的照片。',
  capabilities: readCapabilities['identity-system'],
  endpoints: [{ method: 'GET', pattern: GALLERY_PATH }, { method: 'POST', pattern: GALLERY_PATH },
    { method: 'PATCH', pattern: `${GALLERY_PATH}/:id` }, { method: 'DELETE', pattern: `${GALLERY_PATH}/:id` }],
  createRuntime(context) {
    const controller = createPassportAdminTransport(context);
    return { controller, dataHandler: {}, hasPending: controller.hasPending, clear: controller.clear, clearOnSessionRotation: controller.clear };
  },
  loadComponent: async () => ({ default: (await import('../../PassportGalleryWorkspace.tsx')).PassportGalleryWorkspace }),
};
