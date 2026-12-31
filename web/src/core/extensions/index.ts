export {
  AddonErrorBoundary,
  type AddonErrorBoundaryProps,
} from './AddonErrorBoundary';
export {
  AddonModuleLoader,
  validateSameOriginAddonUrl,
  type AddonModuleImporter,
  type AddonModuleLoaderProps,
  type AddonUrlValidationResult,
} from './AddonModuleLoader';
export {
  EMPTY_UI_MANIFEST,
  ExtensionRegistryProvider,
  normalizeUIManifest,
  UI_MANIFEST_QUERY_KEY,
  useExtensionRegistry,
  useSlotContributions,
  useUIManifest,
  type ExtensionRegistryContextValue,
  type ExtensionRegistryProviderProps,
} from './ExtensionRegistry';
export { resolveAddonIcon, type AddonIconComponent } from './iconMap';
export {
  isSafeInAppPath,
  SchemaAddonView,
  validateAddonActionEndpoint,
  type EndpointValidationResult,
  type SchemaAddonViewProps,
} from './SchemaAddonView';
export {
  Slot,
  SlotContributionContent,
  type SlotContributionContentProps,
  type SlotProps,
} from './Slot';
export {
  isValidUISlotId,
  UI_SLOT_IDS,
  type AddonModuleExports,
  type AddonStatus,
  type AddonTier,
  type AddonView,
  type AddonViewProps,
  type AddonsListResponse,
  type BreakerSnapshot,
  type BreakerState,
  type CapabilitySpec,
  type CgroupLimits,
  type DeclarativeActionSpec,
  type DeclarativeBadgeSpec,
  type DeclarativeFieldItem,
  type DeclarativeStatItem,
  type DeclarativeTableColumn,
  type DeclarativeTableSpec,
  type DeclarativeViewSchema,
  type HealthState,
  type HealthStatus,
  type LocalSlotRegistration,
  type ResolvedSlotContribution,
  type SlotContext,
  type UIAddonMetadata,
  type UIManifest,
  type UISlotContribution,
  type UISlotID,
} from './types';
